import { InvalidArgumentError, isWellFormed, wipe } from '@runsecure/hkdfguard-abstractions';
import { NativeContractError } from './errors.js';
import { NativeCapabilities, type NativeCallResult, type NativeCapabilitySet, type NativeLibrary } from './library.js';
import { Status } from './status.js';

const INT32_MAX = 2 ** 31 - 1;
const EMPTY = new Uint8Array(0);

/**
 * The rules every call to the native library follows, around a {@link NativeLibrary}:
 *
 * - Arguments the header calls invalid are refused with InvalidArgumentError before any native
 *   call: a string that isn't one, or contains NUL or a lone surrogate (the library would see a
 *   different string from the one every message names); a buffer that isn't a Uint8Array or is
 *   longer than 2^31-1 bytes; an output that shares memory with an input.
 * - A call into a group the library lacks returns Status.notSupported without calling native code.
 * - The capacity passed is the output's length, and the written count comes back. On any status
 *   but OK the output is zeroed. A count outside 0..capacity on OK breaks the native contract: the
 *   output is zeroed and NativeContractError thrown.
 * - Nothing here copies a plaintext or a secret: callers own those buffers. (The asynchronous calls
 *   hand the add-on its own copies, which it zeroes.)
 */
export class NativeBinding {
  constructor(private readonly library: NativeLibrary) {}

  get capabilities(): NativeCapabilitySet {
    return this.library.capabilities;
  }

  get libraryPath(): string {
    return this.library.path;
  }

  get libraryVersion(): string | undefined {
    return this.library.version;
  }

  describe(status: number): string | undefined {
    return this.library.describeStatus(status);
  }

  encrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    const a = aad ?? EMPTY;
    checkCall({ service, keyFilePath }, algorithm, { aad: a, plaintext }, { value });
    if (!this.has(NativeCapabilities.aead)) return notSupported(value);
    return complete(this.library.encrypt(service, keyFilePath, algorithm, a, plaintext, value), value, 'hkdfguard_encrypt');
  }

  decrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    const a = aad ?? EMPTY;
    checkCall({ service, keyFilePath }, algorithm, { aad: a, value }, { plaintext });
    if (!this.has(NativeCapabilities.aead)) return notSupported(plaintext);
    return complete(this.library.decrypt(service, keyFilePath, algorithm, a, value, plaintext), plaintext, 'hkdfguard_decrypt');
  }

  encryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    const a = aad ?? EMPTY;
    checkCall({ service }, algorithm, { payload, aad: a, plaintext }, { value });
    if (!this.has(NativeCapabilities.wrapped)) return notSupported(value);
    return complete(this.library.encryptWrapped(service, payload, algorithm, a, plaintext, value), value, 'hkdfguard_encrypt_wrapped');
  }

  decryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    const a = aad ?? EMPTY;
    checkCall({ service }, algorithm, { payload, aad: a, value }, { plaintext });
    if (!this.has(NativeCapabilities.wrapped)) return notSupported(plaintext);
    return complete(this.library.decryptWrapped(service, payload, algorithm, a, value, plaintext), plaintext, 'hkdfguard_decrypt_wrapped');
  }

  openSecretFile(path: string, wrapped: Uint8Array): NativeCallResult {
    checkCall({ path }, undefined, {}, { wrapped });
    if (!this.has(NativeCapabilities.secrets)) return notSupported(wrapped);
    return complete(this.library.openSecretFile(path, wrapped), wrapped, 'hkdfguard_open_secret_file');
  }

  unwrapSecret(service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): NativeCallResult {
    checkCall({ service, secretName }, undefined, { wrapped }, { secret });
    if (!this.has(NativeCapabilities.secrets)) return notSupported(secret);
    return complete(this.library.unwrapSecret(service, secretName, wrapped, secret), secret, 'hkdfguard_unwrap_secret');
  }

  /** hkdfguard_generate_and_wrap_dek, off the event loop. `payload` should be WRAPPED_MAX_LENGTH bytes. */
  async generateAndWrapDek(service: string, payload: Uint8Array): Promise<NativeCallResult> {
    checkCall({ service }, undefined, {}, { payload });
    if (!this.has(NativeCapabilities.wrapped)) return notSupported(payload);
    return completeAsync(this.library.generateAndWrapDek(service, payload), payload, 'hkdfguard_generate_and_wrap_dek');
  }

  /** hkdfguard_encrypt, off the event loop: for the call that opens a key file's session. */
  async encryptAsync(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    const a = aad ?? EMPTY;
    checkCall({ service, keyFilePath }, algorithm, { aad: a, plaintext }, { value });
    if (!this.has(NativeCapabilities.aead)) return notSupported(value);
    return completeAsync(this.library.encryptAsync(service, keyFilePath, algorithm, a, plaintext, value), value, 'hkdfguard_encrypt');
  }

  /** hkdfguard_encrypt_wrapped, off the event loop: for the call that opens a wrapped key's session. */
  async encryptWrappedAsync(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    const a = aad ?? EMPTY;
    checkCall({ service }, algorithm, { payload, aad: a, plaintext }, { value });
    if (!this.has(NativeCapabilities.wrapped)) return notSupported(value);
    return completeAsync(this.library.encryptWrappedAsync(service, payload, algorithm, a, plaintext, value), value, 'hkdfguard_encrypt_wrapped');
  }

  /** hkdfguard_wrapped_key_release, off the event loop: its status. */
  async releaseWrappedKey(service: string, payload: Uint8Array): Promise<number> {
    checkCall({ service }, undefined, { payload }, {});
    if (!this.has(NativeCapabilities.wrapped)) return Status.notSupported;
    return this.library.releaseWrappedKey(service, payload);
  }

  /** hkdfguard_harden_process_with_flags: its status. */
  hardenProcess(flags: number): number {
    if (!Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) throw new InvalidArgumentError('The hardening flags must be a 32-bit unsigned integer.');
    if (!this.has(NativeCapabilities.hardening)) return Status.notSupported;
    return this.library.hardenProcess(flags);
  }

  private has(group: number): boolean {
    return (this.library.capabilities & group) === group;
  }
}

function notSupported(output: Uint8Array): NativeCallResult {
  wipe(output);
  return [Status.notSupported, 0];
}

/**
 * Holds the native side to its contract: the output is zeroed on any status but OK (the header
 * promises that for a decrypt; it is done here regardless), and a count outside 0..capacity on OK
 * zeroes it and throws.
 */
function complete([status, written]: NativeCallResult, output: Uint8Array, fn: string): NativeCallResult {
  if (status !== Status.ok) {
    wipe(output);
    return [status, written];
  }
  if (!Number.isInteger(written) || written < 0 || written > output.length) {
    wipe(output);
    throw new NativeContractError(`${fn} reported ${written} bytes written into a ${output.length}-byte buffer; the result was discarded.`);
  }
  return [status, written];
}

async function completeAsync(call: Promise<NativeCallResult>, output: Uint8Array, fn: string): Promise<NativeCallResult> {
  let result: NativeCallResult;
  try {
    result = await call;
  } catch (error) {
    wipe(output);
    throw error;
  }
  return complete(result, output, fn);
}

function checkCall(strings: Record<string, string>, algorithm: number | undefined,
  inputs: Record<string, Uint8Array>, outputs: Record<string, Uint8Array>): void {
  for (const [name, value] of Object.entries(strings)) {
    if (typeof value !== 'string') throw new InvalidArgumentError(`${name} must be a string.`);
    // The library reads a C string: it would see only what comes before a NUL, or a lone surrogate
    // as U+FFFD - a different name from the one every message here gives.
    if (value.includes('\0')) throw new InvalidArgumentError(`${name} contains a NUL character.`);
    if (!isWellFormed(value)) throw new InvalidArgumentError(`${name} is not valid UTF-16 (it has a lone surrogate).`);
  }
  if (algorithm !== undefined && (!Number.isInteger(algorithm) || algorithm < -INT32_MAX - 1 || algorithm > INT32_MAX)) {
    throw new InvalidArgumentError('The algorithm must be a 32-bit integer.');
  }
  const buffers = { ...inputs, ...outputs };
  for (const [name, value] of Object.entries(buffers)) {
    if (!(value instanceof Uint8Array)) throw new InvalidArgumentError(`${name} must be a Uint8Array.`);
    if (value.length > INT32_MAX) throw new InvalidArgumentError(`${name} is longer than ${INT32_MAX} bytes.`);
    // Another thread (a Worker) can change shared memory while the library reads it - after a length
    // or overlap check here - or read a secret the library writes into it.
    if (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer) {
      throw new InvalidArgumentError(`${name} must not be a view of a SharedArrayBuffer: copy it into a Uint8Array of its own.`);
    }
  }
  for (const [outputName, output] of Object.entries(outputs)) {
    for (const [name, value] of Object.entries(buffers)) {
      if (name !== outputName && overlaps(output, value)) {
        throw new InvalidArgumentError(`${outputName} must not share memory with ${name}.`);
      }
    }
  }
}

/** Whether two views share any byte of the same ArrayBuffer. Empty views share nothing. */
export function overlaps(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length === 0 || b.length === 0 || a.buffer !== b.buffer) return false;
  return a.byteOffset < b.byteOffset + b.byteLength && b.byteOffset < a.byteOffset + a.byteLength;
}
