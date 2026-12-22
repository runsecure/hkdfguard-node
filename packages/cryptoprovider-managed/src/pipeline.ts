import { randomFillSync } from 'node:crypto';
import { Transform, type Writable } from 'node:stream';
import {
  AeadAlgorithm, aeadValueLength, ClosedError, configurationAad, InvalidArgumentError, KeyNotFoundError, wipe,
  type EncryptedFormatProvider, type PipelineDataProtector as PipelineDataProtectorContract,
} from '@runsecure/hkdfguard-abstractions';
import { isWritable, writeChunks } from '@runsecure/hkdfguard-abstractions/internal';
import { AttributeNames, HkdfGuardTelemetry, SpanNames } from '@runsecure/hkdfguard-diagnostics';
import { base64Bytes, openValue, sealValue } from './codec.js';
import { AeadSession, EncryptionBudget, KEY_SIZE } from './session.js';

const encoder = new TextEncoder();

// What pipelineForTests hands the next constructor call: a key and budget of the test's own.
let pendingInternals: { key?: Uint8Array; budget?: EncryptionBudget } | undefined;

/**
 * Tests only: a pipeline protector over a given key and budget. Exported from this module for the
 * package's own tests, never from the package index - the exports map keeps it out of reach.
 */
export function pipelineForTests(formatProvider: EncryptedFormatProvider, keyVersion: number,
  internals: { key?: Uint8Array; budget?: EncryptionBudget }, algorithm?: AeadAlgorithm): PipelineDataProtector {
  pendingInternals = internals;
  try {
    return new PipelineDataProtector(formatProvider, keyVersion, algorithm);
  } finally {
    pendingInternals = undefined;
  }
}

// Set by PipelineDataProtector's static block.
let sessionOf: (protector: PipelineDataProtector) => AeadSession;

/** Tests only: a protector's session, to check its key (K_chacha, for ChaCha20-Poly1305) is zeroed. Never exported from the package index. */
export function pipelineSessionForTests(protector: PipelineDataProtector): AeadSession {
  return sessionOf(protector);
}

/**
 * The managed pipeline data protector (PipelineDataProtector in @runsecure/hkdfguard-abstractions):
 * encrypts a deployment's secrets in the pipeline, before any key file exists, with no native
 * library, no KEK and no key ring.
 *
 * - It generates one random 32-byte DEK for its whole life and uses it with `algorithm` alone -
 *   AES-256-GCM unless another is given - deriving K_chacha from it for ChaCha20-Poly1305.
 * - **The DEK exists in memory only, and is persisted only on the host.** No public API accepts a
 *   DEK, and none may be added. It leaves the process only through {@link writeDek} or
 *   {@link keyBase64}, to the hkdfguard CLI that wraps it on the host (`hkdfguard wrap --dek-stdin`)
 *   or seals it for the host (`hkdfguard seal-dek --dek-stdin`). Never write it to a secret store, a
 *   pipeline variable, an artifact, a cache or a log. So every pipeline run makes a new DEK; deploy
 *   the run's values and its key file together.
 * - Each value is bound to its secret identifier (the configuration key it will be stored under)
 *   and stamped with `keyVersion`, in the same value form a key file's provider reads.
 * - Neither the key file nor the DEK records the algorithm: the host must register the key file at
 *   `keyVersion` with the same `algorithm`. Emit both with the key file, as the host's KeyFiles entry
 *   (`{ "Version": keyVersion, "Path": ..., "Algorithm": ... }`), so the two can't drift apart.
 * - writeDek and keyBase64 hand over the DEK, never K_chacha: the host derives K_chacha itself.
 * - close() zeroes the DEK, K_chacha and the base64 buffer; every later operation throws ClosedError.
 *
 * Node has no pinned memory: zeroing reaches these buffers, not copies OpenSSL may have made.
 *
 * @example
 * ```ts
 * const protector = new PipelineDataProtector(new DefaultFormatProvider(), 7, AeadAlgorithm.ChaCha20Poly1305);
 * try {
 *   const value = protector.encrypt(secret, 'ConnectionStrings:Orders');
 *   // ... write the values; then hand the DEK to hkdfguard wrap (or seal-dek) on standard input:
 *   await protector.writeDek(child.stdin);
 *   // ... and emit the host's KeyFiles entry beside the key file:
 *   const entry = { Version: protector.keyVersion, Path: keyFilePath, Algorithm: aeadAlgorithmName(protector.algorithm) };
 * } finally {
 *   protector.close();
 * }
 * ```
 */
export class PipelineDataProtector implements PipelineDataProtectorContract {
  readonly #session: AeadSession;
  readonly #key: Uint8Array;
  #base64: Uint8Array | undefined;
  #closed = false;

  /**
   * @param formatProvider Formats and parses the protected values - e.g. the dek package's DefaultFormatProvider.
   * @param keyVersion The version stamped on every value - the version this key will be registered under once wrapped.
   * @param algorithm The one algorithm the key is used with; the key file it is wrapped into must be configured with the same.
   */
  constructor(
    private readonly formatProvider: EncryptedFormatProvider,
    readonly keyVersion: number,
    readonly algorithm: AeadAlgorithm = AeadAlgorithm.Aes256Gcm,
  ) {
    // Set only by pipelineForTests, for the length of this synchronous constructor call.
    const internals = pendingInternals ?? {};
    pendingInternals = undefined;
    if (formatProvider === undefined || formatProvider === null) {
      throw new InvalidArgumentError('A format provider is required.');
    }
    // Checked before any key exists: a version no reader accepts would only fail once the DEK is delivered.
    if (typeof keyVersion !== 'number' || !Number.isInteger(keyVersion) || keyVersion < -(2 ** 31) || keyVersion > 2 ** 31 - 1) {
      throw new InvalidArgumentError(`The key version must be a 32-bit integer, not ${String(keyVersion)}.`);
    }
    this.#key = internals.key ?? randomFillSync(new Uint8Array(KEY_SIZE));
    // The session takes a copy: it zeroes what it is given (or derives K_chacha from it), while the
    // DEK itself stays here for keyBase64 and writeDek until close.
    try {
      this.#session = new AeadSession(algorithm, Uint8Array.from(this.#key), internals.budget ?? new EncryptionBudget());
    } catch (error) {
      wipe(this.#key);
      throw error;
    }
  }

  static {
    sessionOf = (protector) => protector.#session;
  }

  /** Encryptions performed under this key so far. */
  get encryptionCount(): number {
    return this.#session.budget.count;
  }

  /**
   * The DEK - never K_chacha - base64-encoded as ASCII bytes: encoded once, into a buffer zeroed on
   * close. Encoded byte to byte, so the DEK never exists as a string, which could not be zeroed.
   */
  keyBase64(): Uint8Array {
    this.#requireOpen();
    this.#base64 ??= base64Bytes(this.#key);
    return this.#base64;
  }

  /**
   * Writes the DEK - never K_chacha - to `destination` as `hkdfguard wrap --dek-stdin` and
   * `hkdfguard seal-dek --dek-stdin` read it: its base64 form as ASCII, no line ending. Encoded straight from the key into a Buffer of its own - never through a
   * string, nor the buffer {@link keyBase64} returns - which is zeroed once the stream is done with
   * it: its write called back, or the stream closed. An abort destroys `destination` first, so no
   * more of the key is written, and still zeroes the buffer only once the stream lets go of it.
   * Resolves once the stream has accepted the bytes; `destination` is left open. See
   * PipelineDataProtector.writeDek.
   * @throws TypeError (rejecting) destination isn't a Writable, or is a Transform (a PassThrough among
   *   them), which hands the very buffer it is given to its reader, so zeroing it would zero what the
   *   reader gets
   * @throws ClosedError (rejecting) the protector has been closed; nothing is written
   * @throws HkdfGuardError (rejecting; ERR_HKDFGUARD_INVALID_STATE) destination has already ended or been destroyed
   */
  async writeDek(destination: Writable, signal?: AbortSignal): Promise<void> {
    if (!isWritable(destination)) throw new TypeError('destination must be a Writable stream.');
    if (destination instanceof Transform) {
      throw new TypeError("destination is a Transform (such as a PassThrough), which hands the key's buffer to its reader as it is: "
        + 'it would read zeros once the buffer is zeroed. Write to the process\'s stdin, a socket or a file stream.');
    }
    this.#requireOpen();
    signal?.throwIfAborted();

    const encoded = base64Bytes(this.#key);
    const ascii = Buffer.from(encoded.buffer, encoded.byteOffset, encoded.length);
    // Zeroed by writeChunks, exactly once, when the stream is done with it - never sooner.
    await writeChunks(destination, [ascii], signal, wipe);
  }

  encrypt(plaintext: Uint8Array | string, secretIdentifier: string): string {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    return telemetry.withSpan(SpanNames.dataProtection.protectorEncrypt, (span) => {
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.protectorEncrypt, {
        [AttributeNames.name]: secretIdentifier, [AttributeNames.plaintextLength]: plaintext.length,
      });
      this.#requireOpen();
      const aad = configurationAad(secretIdentifier);

      // The session zeroes what it encrypts; the caller's plaintext is theirs to keep.
      const scratch = typeof plaintext === 'string' ? encoder.encode(plaintext) : Uint8Array.from(plaintext);
      try {
        const value = new Uint8Array(aeadValueLength(scratch.length));
        sealValue(this.#session, scratch, value, aad);
        return this.formatProvider.format(this.keyVersion, value);
      } finally {
        wipe(scratch);
      }
    });
  }

  /**
   * @throws KeyNotFoundError the value names a different key version.
   * @throws AuthenticationFailedError the value was encrypted for a different identifier, or altered.
   */
  decrypt(encrypted: string, secretIdentifier: string, result: Uint8Array): number {
    const telemetry = HkdfGuardTelemetry.dataProtection;
    return telemetry.withSpan(SpanNames.dataProtection.protectorDecrypt, (span) => {
      telemetry.logSensitiveOperation(span, SpanNames.dataProtection.protectorDecrypt, {
        [AttributeNames.name]: secretIdentifier, [AttributeNames.encryptedLength]: encrypted.length,
      });
      this.#requireOpen();
      const aad = configurationAad(secretIdentifier);
      const value = this.formatProvider.parse(encrypted);
      if (value.keyVersion !== this.keyVersion) {
        throw new KeyNotFoundError(`No key is registered for version ${value.keyVersion}.`);
      }
      return openValue(this.#session, value.value, result, aad);
    });
  }

  maxDecryptedLength(encrypted: string): number {
    return this.formatProvider.maxDecryptedLength(encrypted);
  }

  /** Zeroes the DEK, K_chacha (the session's key) and the base64 form. Safe to call more than once. */
  close(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#session.close();
    wipe(this.#key);
    wipe(this.#base64);
  }

  #requireOpen(): void {
    if (this.#closed) {
      throw new ClosedError('This pipeline data protector has been closed.');
    }
  }
}
