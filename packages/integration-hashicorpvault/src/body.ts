// How every HkdfGuard Vault integration reads Vault's answers: the whole body, into a buffer that is
// zeroed, and - for a refusal - the errors Vault listed and the message they make.
import { STATUS_CODES } from 'node:http';
import { wipe } from '@runsecure/hkdfguard-abstractions';
import { VaultRequestError } from './errors.js';

/** The largest refusal the KV secret cache and the pipeline writer read, in bytes; Vault's are far smaller. */
export const MAX_ERROR_BODY_LENGTH = 64 * 1024;

/**
 * A growable buffer that zeroes what it held: each smaller buffer as it grows, and the last on
 * {@link close}. What request bodies are written into and response bodies read into.
 */
export class SecureBuffer {
  static readonly #MINIMUM_CAPACITY = 256;
  static readonly #MAXIMUM_INITIAL_CAPACITY = 1 << 20;

  // Buffer.alloc, never the shared pool allocUnsafe draws from, so zeroing it reaches every copy.
  #buffer: Buffer;
  #length = 0;

  /** @param expectedLength room to make at first (within limits); 0 if unknown */
  constructor(expectedLength = 0) {
    this.#buffer = Buffer.alloc(Math.min(Math.max(expectedLength, SecureBuffer.#MINIMUM_CAPACITY), SecureBuffer.#MAXIMUM_INITIAL_CAPACITY));
  }

  get length(): number {
    return this.#length;
  }

  /** The bytes written, in place: valid until the buffer next grows or is closed. */
  view(): Buffer {
    return this.#buffer.subarray(0, this.#length);
  }

  writeByte(b: number): void {
    this.#reserve(1);
    this.#buffer[this.#length++] = b;
  }

  /**
   * Appends `data`: bytes, or a string encoded as `encoding`. A string is encoded straight into this
   * buffer - never through Buffer.from, which copies one under 4 KiB through Node's shared pool,
   * where it would stay unzeroed (security review H16).
   */
  write(data: Uint8Array | string, encoding: 'latin1' | 'utf8' = 'latin1'): void {
    if (typeof data === 'string') {
      const length = Buffer.byteLength(data, encoding);
      this.#reserve(length);
      this.#length += this.#buffer.write(data, this.#length, length, encoding);
      return;
    }
    this.#reserve(data.length);
    this.#buffer.set(data, this.#length);
    this.#length += data.length;
  }

  /** Zeroes what the buffer holds. Safe to call more than once. */
  close(): void {
    wipe(this.#buffer);
    this.#length = 0;
  }

  #reserve(count: number): void {
    if (this.#buffer.length - this.#length >= count) return;
    const larger = Buffer.alloc(Math.max(this.#buffer.length * 2, this.#length + count));
    larger.set(this.#buffer.subarray(0, this.#length));
    wipe(this.#buffer);
    this.#buffer = larger;
  }
}

/**
 * The whole of `body` - a response's chunks, chunksOf(response) - in a {@link SecureBuffer} the
 * caller closes; undefined, with nothing kept, once it is over `maxLength` bytes (the rest isn't
 * read). Each chunk is zeroed once copied: it may hold a secret. Rejects with the body's own failure
 * (a lost connection), having zeroed what it read.
 * @param expectedLength room to make at first: the response's Content-Length, if known
 */
export async function readBody(body: AsyncIterable<Uint8Array>, maxLength = Number.POSITIVE_INFINITY, expectedLength = 0): Promise<SecureBuffer | undefined> {
  const buffer = new SecureBuffer(Math.min(expectedLength, maxLength));
  try {
    for await (const chunk of body) {
      const over = buffer.length + chunk.length > maxLength;
      if (!over) buffer.write(chunk);
      wipe(chunk);
      if (over) {
        buffer.close();
        return undefined;
      }
    }
    return buffer;
  } catch (error) {
    buffer.close();
    throw error;
  }
}

/**
 * The errors a refusal's body lists: `{"errors":[...]}` (each one that isn't a string as its JSON
 * text), or failing that `{"error":"..."}`; an empty list for a JSON object listing none; undefined
 * for a body that isn't a JSON object, or whose "errors" isn't an array. A refusal holds no secret,
 * so is read as a string.
 */
export function readVaultErrors(body: Uint8Array): string[] | undefined {
  let root: unknown;
  try {
    root = JSON.parse(Buffer.from(body.buffer, body.byteOffset, body.length).toString('utf8'));
  } catch {
    return undefined;
  }
  if (typeof root !== 'object' || root === null || Array.isArray(root)) return undefined;
  const { errors, error } = root as { errors?: unknown; error?: unknown };
  if (errors !== undefined && !Array.isArray(errors)) return undefined;
  const listed = (errors ?? []).map((e: unknown) => (typeof e === 'string' ? e : JSON.stringify(e)));
  if (listed.length === 0 && typeof error === 'string' && error !== '') return [error];
  return listed;
}

/** A KV read's refusal, as {@link readKvRefusal} reads its body. */
export interface KvReadRefusal {
  /** The errors Vault listed - or, with none, the warnings it gave - for the message; undefined for a body that isn't Vault's JSON. */
  readonly errors: string[] | undefined;
  /** Whether a 404 with this body means nothing is at the path, as opposed to a failure. */
  readonly notFound: boolean;
}

/**
 * The body of a refused KV read: whether it is Vault's answer for "nothing at the path", and what to
 * say otherwise. Nothing is at the path only when the body is one of Vault's two answers for it:
 * `{"errors":[]}`, or - a KV version 2 secret whose latest version is deleted - its `data` holding
 * `metadata` and a null `data`; in neither case with a warning. Every other 404 is a failure: one
 * naming an error (no such mount), one with a warning (a KV version 2 mount read at a version 1 path
 * answers 404 with only "Invalid path for a versioned K/V secrets engine"), or one that isn't
 * Vault's JSON (a proxy's or gateway's page, even JSON such as `{"message":"no route"}`).
 */
export function readKvRefusal(body: Uint8Array): KvReadRefusal {
  const errors = readVaultErrors(body);
  if (errors === undefined) return { errors, notFound: false };
  const root = JSON.parse(Buffer.from(body.buffer, body.byteOffset, body.length).toString('utf8')) as Record<string, unknown>;
  const warnings = Array.isArray(root.warnings) ? root.warnings.map((w: unknown) => (typeof w === 'string' ? w : JSON.stringify(w))) : [];
  const quiet = (root.warnings === undefined || root.warnings === null || warnings.length === 0) && errors.length === 0;
  const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
  const deleted = isObject(root.data) && isObject(root.data.metadata) && root.data.data === null;
  const notFound = quiet && ((Array.isArray(root.errors) && root.errors.length === 0) || (root.errors === undefined && deleted));
  return { errors: errors.length === 0 && warnings.length > 0 ? warnings : errors, notFound };
}

/** How much of the errors a refusal lists its message quotes, in UTF-16 code units. */
export const MAX_QUOTED_ERRORS_LENGTH = 512;

/**
 * `errors` joined by `separator` as a message quotes them: whoever answered as Vault wrote them, and
 * the message reaches logs, so each control character (a line break that would start a forged log
 * line, a terminal escape) becomes a space, and at most {@link MAX_QUOTED_ERRORS_LENGTH} is quoted,
 * saying how long the whole was when it is cut.
 */
export function quotedErrors(errors: readonly string[], separator: string): string {
  // C0, DEL and C1 controls, and the line and paragraph separators.
  const text = errors.join(separator).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
  if (text.length <= MAX_QUOTED_ERRORS_LENGTH) return text;
  // Not cut between the halves of a surrogate pair.
  const high = text.charCodeAt(MAX_QUOTED_ERRORS_LENGTH - 1);
  const end = high >= 0xd800 && high <= 0xdbff ? MAX_QUOTED_ERRORS_LENGTH - 1 : MAX_QUOTED_ERRORS_LENGTH;
  return `${text.slice(0, end)}... (${text.length} characters)`;
}

/**
 * Vault's answer as the KV secret cache and the pipeline writer describe it: its status, the
 * status's name as .NET's HttpStatusCode spells it, and the errors it listed - "400 BadRequest:
 * cipher: message authentication failed".
 */
export function describeAnswer(status: number, errors: readonly string[] | undefined): string {
  const name = STATUS_CODES[status]?.replace(/[^A-Za-z0-9]/g, '');
  const detail = errors !== undefined && errors.length > 0 ? `: ${quotedErrors(errors, '; ')}` : '';
  return `${status}${name ? ` ${name}` : ''}${detail}`;
}

/**
 * Vault's refusal - `status`, and the `errors` its body listed ({@link readVaultErrors}) - as the
 * {@link VaultRequestError} the KV secret cache and the pipeline writer report: "Vault answered
 * 403 Forbidden: permission denied", after `what` if given ("Couldn't read 'myapp/db': Vault
 * answered ..."). Transient (429, or a 5xx other than 501) as its status says.
 */
export function vaultRefusal(status: number, errors: readonly string[] | undefined, what?: string): VaultRequestError {
  const answered = `Vault answered ${describeAnswer(status, errors)}`;
  return new VaultRequestError(what === undefined ? answered : `${what}: ${answered}`, { statusCode: status });
}
