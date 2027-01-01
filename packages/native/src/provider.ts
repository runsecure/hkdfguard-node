import {
  aeadMaxPlaintextLength, aeadValueLength, ClosedError, InvalidArgumentError, wipe,
  type AeadAlgorithm, type CryptoProvider,
} from '@runsecure/hkdfguard-abstractions';
import { HkdfGuardLog, type Logger } from '@runsecure/hkdfguard-diagnostics';
import { AEAD_MAX_PLAINTEXT_LENGTH, NativeContractError, Status, type NativeCallResult } from '@runsecure/hkdfguard-native-interop';
import { mapNativeStatus, NativeKeyIdentity, type NativePhase } from './errors.js';
import type { NativeAead } from './nativeaead.js';

/** The probe's AAD: matches no purpose a protector or cache produces. */

/** Whether two views share any byte of memory. */
function overlaps(a: Uint8Array, b: Uint8Array): boolean {
  if (a.buffer !== b.buffer || a.byteLength === 0 || b.byteLength === 0) return false;
  return a.byteOffset < b.byteOffset + b.byteLength && b.byteOffset < a.byteOffset + a.byteLength;
}
export const OPEN_AAD: Uint8Array = new TextEncoder().encode('HkdfGuard.Native:open');

/** The shortest value: an empty plaintext's nonce and tag, in base64. */
const MIN_VALUE_LENGTH = aeadValueLength(0);

/** The operation name a failed release is logged under. */
export const RELEASE_OPERATION = 'hkdfguard.native.release_wrapped_key';

const CONSTRUCT = Symbol('NativeCryptoProvider');

interface Internals {
  native: NativeAead;
  serviceName: string;
  keyFilePath: string | undefined;
  /** A native ephemeral key's payload, exactly its length; ownership transfers. */
  payload: Uint8Array | undefined;
  algorithm: AeadAlgorithm;
  logger: Logger | undefined;
}

/** A provider over a key file, not yet opened. For the factory; never exported from the package index. */
export function keyFileProvider(native: NativeAead, serviceName: string, keyFilePath: string, algorithm: AeadAlgorithm, logger?: Logger): NativeCryptoProvider {
  return construct({ native, serviceName, keyFilePath, payload: undefined, algorithm, logger });
}

/**
 * A provider over a native ephemeral key's payload, not yet opened; ownership of `payload` transfers.
 * For the factory; never exported from the package index.
 */
export function wrappedKeyProvider(native: NativeAead, serviceName: string, payload: Uint8Array, algorithm: AeadAlgorithm, logger?: Logger): NativeCryptoProvider {
  return construct({ native, serviceName, keyFilePath: undefined, payload, algorithm, logger });
}

// Set by NativeCryptoProvider's static block.
let construct: (internals: Internals) => NativeCryptoProvider;
let internalsOf: (provider: NativeCryptoProvider) => { payload: Uint8Array | undefined; open(): Promise<void> };

/** The factory's probe: opens the key's native session. Never exported from the package index. */
export function openProvider(provider: NativeCryptoProvider): Promise<void> {
  return internalsOf(provider).open();
}

/** Tests only: whether a native ephemeral key's payload has been zeroed. Never exported from the package index. */
export function payloadIsZeroedForTests(provider: NativeCryptoProvider): boolean {
  const payload = internalsOf(provider).payload;
  return payload !== undefined && payload.every((b) => b === 0);
}

/**
 * A key held by the native HkdfGuard library: a key file's DEK, or a native ephemeral key's (a
 * payload the library generated and wrapped, kept here in memory only). The DEK - and, for
 * ChaCha20-Poly1305, K_chacha - never enters this process's memory: every call hands the caller's
 * buffers straight to the library, which encrypts into the value form and decrypts from it.
 * Nothing is copied or base64-encoded here.
 *
 * Created only by {@link NativeCryptoProviderFactory}, which opens the key's native session first.
 * encrypt and decrypt are synchronous: a call that has to reopen the session (after an idle
 * eviction, or a key file change) does so on the calling thread, which on a TPM takes tens to
 * hundreds of milliseconds; every other call is in-memory AEAD.
 *
 * Its state changes - access suspended and resumed, the encryption limit, the policy's maximum ages
 * - are logged once each, never per call.
 */
export class NativeCryptoProvider implements CryptoProvider {
  readonly #native: NativeAead;
  readonly #identity: NativeKeyIdentity;
  readonly #logger: Logger | undefined;
  // A native ephemeral key's payload: never exposed, logged or written anywhere. Undefined for a key file.
  readonly #payload: Uint8Array | undefined;

  // 1 while the provider is live, plus one per call in flight. close takes the 1 away; whoever
  // brings it to 0 releases a native ephemeral key's session and zeroes its payload - so neither
  // happens under a call still using them (a logger that closes the provider, say).
  #references = 1;
  #closed = false;
  #released: Promise<void> | undefined;

  // Logged once per change, never per call.
  #suspended = false;
  #loggedEncryptionLimit = false;
  #loggedRotationRequired = false;
  #loggedPayloadExpired = false;

  /** The service whose KEK the key is wrapped under. */
  readonly serviceName: string;
  /** The key file's full path; undefined for a native ephemeral key. */
  readonly keyFilePath: string | undefined;
  readonly algorithm: AeadAlgorithm;

  /** @internal Use NativeCryptoProviderFactory. */
  private constructor(token: symbol, internals: Internals) {
    if (token !== CONSTRUCT) throw new TypeError('A NativeCryptoProvider is created by NativeCryptoProviderFactory.');
    this.#native = internals.native;
    this.serviceName = internals.serviceName;
    this.keyFilePath = internals.keyFilePath;
    this.#payload = internals.payload;
    this.algorithm = internals.algorithm;
    this.#logger = internals.logger;
    this.#identity = new NativeKeyIdentity(internals.serviceName, internals.keyFilePath, internals.algorithm);
  }

  static {
    construct = (internals) => new NativeCryptoProvider(CONSTRUCT, internals);
    internalsOf = (provider) => ({ payload: provider.#payload, open: () => provider.#open() });
  }

  /** True for a native ephemeral key, whose payload lives only in this provider. */
  get isWrapped(): boolean {
    return this.#payload !== undefined;
  }

  /** The value form's length plus one byte, for the NUL the library writes after it. */
  valueBufferLength(plaintextLength: number): number {
    return aeadValueLength(plaintextLength) + 1;
  }

  maxPlaintextLength(valueLength: number): number {
    return aeadMaxPlaintextLength(valueLength);
  }

  /**
   * Encrypts in the library. `plaintext` is zeroed on every path, including those that never reach it.
   * @throws ClosedError the provider has been closed
   * @throws InvalidArgumentError plaintext is over the native maximum, or value is smaller than valueBufferLength(plaintext.length)
   * @throws EncryptionLimitReachedError the key reached its encryption budget, or the native policy's encrypt_max_age_seconds
   * @throws KeyAccessSuspendedError the library suspended access to the key
   * @throws NativeKeyError the library refused for any other reason (spec §11)
   */
  encrypt(plaintext: Uint8Array, value: Uint8Array, aad?: Uint8Array): number {
    try {
      if (!this.#enter()) throw new ClosedError('This crypto provider has been closed.');
      try {
        if (plaintext.length > AEAD_MAX_PLAINTEXT_LENGTH) {
          throw new InvalidArgumentError(`The plaintext is ${plaintext.length} bytes, over the native maximum of ${AEAD_MAX_PLAINTEXT_LENGTH}.`);
        }
        const expected = aeadValueLength(plaintext.length);
        if (value.length < expected + 1) {
          throw new InvalidArgumentError(`The value buffer holds ${value.length} bytes; encrypting ${plaintext.length} bytes needs ${expected + 1}, with the NUL.`);
        }
        // As the managed provider: the library would read plaintext it is overwriting, and the
        // plaintext is zeroed afterwards - which would zero the value too.
        if (overlaps(plaintext, value.subarray(0, expected + 1))) {
          throw new InvalidArgumentError('The plaintext and the value buffer overlap: encrypt from a buffer of its own, as the plaintext is zeroed once encrypted.');
        }

        const [status, written] = this.#payload === undefined
          ? this.#native.encrypt(this.serviceName, this.keyFilePath!, this.algorithm, aad, plaintext, value)
          : this.#native.encryptWrapped(this.serviceName, this.#payload, this.algorithm, aad, plaintext, value);
        if (status !== Status.ok) throw this.#failed(status, 'encrypt');

        this.#succeeded();
        if (written !== expected) {
          wipe(value);
          throw new NativeContractError(
            `${this.#identity}: the native library reported writing ${written} characters, not the ${expected} a value of ${plaintext.length} bytes takes.`);
        }
        return written;
      } finally {
        this.#exit();
      }
    } finally {
      wipe(plaintext);
    }
  }

  /**
   * Decrypts in the library. `result` is zeroed when it fails.
   * @throws ClosedError the provider has been closed
   * @throws InvalidArgumentError value can't be a value (its length isn't a multiple of 4, or is below 40), or result is smaller than maxPlaintextLength(value.length)
   * @throws AuthenticationFailedError the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK
   * @throws KeyAccessSuspendedError the library suspended access to the key
   * @throws NativeKeyError the library refused for any other reason (spec §11)
   */
  decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    try {
      return this.#decrypt(value, result, aad);
    } catch (error) {
      // result is zeroed whenever decrypt fails - whatever the library wrote, or it held before.
      if (result instanceof Uint8Array) wipe(result);
      throw error;
    }
  }

  #decrypt(value: Uint8Array, result: Uint8Array, aad?: Uint8Array): number {
    if (!this.#enter()) throw new ClosedError('This crypto provider has been closed.');
    try {
      // The format provider has already refused anything that isn't canonical: a backstop.
      if (value.length % 4 !== 0 || value.length < MIN_VALUE_LENGTH) {
        throw new InvalidArgumentError(`The value is ${value.length} characters: a value's length is a multiple of 4, and at least ${MIN_VALUE_LENGTH}.`);
      }
      const max = this.maxPlaintextLength(value.length);
      if (result.length < max) {
        throw new InvalidArgumentError(`The result buffer holds ${result.length} bytes; a value of ${value.length} characters needs ${max}.`);
      }

      const [status, written] = this.#payload === undefined
        ? this.#native.decrypt(this.serviceName, this.keyFilePath!, this.algorithm, aad, value, result)
        : this.#native.decryptWrapped(this.serviceName, this.#payload, this.algorithm, aad, value, result);
      if (status !== Status.ok) throw this.#failed(status, 'decrypt');

      this.#succeeded();
      if (written < 0 || written > max) {
        wipe(result);
        throw new NativeContractError(
          `${this.#identity}: the native library reported ${written} bytes of plaintext, outside the 0-${max} a value of ${value.length} characters holds.`);
      }
      return written;
    } finally {
      this.#exit();
    }
  }

  /**
   * Marks the provider closed; later calls throw ClosedError, with the plaintext zeroed. A key
   * file's native session is left to the library, which wipes it after its idle timeout, when the
   * file changes, or at process exit. A native ephemeral key's session is released - off the event
   * loop - and its payload zeroed, as soon as calls already in flight finish; a failed release is
   * logged, never thrown, since idle eviction ends the session anyway. Safe to call more than once.
   */
  close(): Promise<void> {
    if (!this.#closed) {
      this.#closed = true;
      this.#exit();
    }
    return this.#released ?? Promise.resolve();
  }

  /**
   * The §6.2 probe: an empty plaintext under OPEN_AAD, its value discarded, off the event loop. Runs
   * every check a first call runs - key file trust, KEK access, policy, memory locking, the
   * algorithm - so a bad key fails here rather than at the first encrypt.
   */
  async #open(): Promise<void> {
    const plaintext = new Uint8Array(0);
    const value = new Uint8Array(MIN_VALUE_LENGTH + 1);
    let result: NativeCallResult;
    try {
      result = this.#payload === undefined
        ? await this.#native.encryptAsync(this.serviceName, this.keyFilePath!, this.algorithm, OPEN_AAD, plaintext, value)
        : await this.#native.encryptWrappedAsync(this.serviceName, this.#payload, this.algorithm, OPEN_AAD, plaintext, value);
    } finally {
      wipe(value);
    }
    if (result[0] !== Status.ok) throw mapNativeStatus(result[0], 'open', this.#identity, this.#native);
  }

  #failed(status: number, phase: NativePhase): Error {
    this.#logState(status);
    return mapNativeStatus(status, phase, this.#identity, this.#native);
  }

  #succeeded(): void {
    if (this.#suspended) {
      this.#suspended = false;
      quietly(() => HkdfGuardLog.nativeKeyAccessResumed(this.#logger, this.#identity.toString()));
    }
  }

  #logState(status: number): void {
    const logger = this.#logger;
    const key = this.#identity.toString();
    switch (status) {
      case Status.sessionSuspended:
        if (!this.#suspended) {
          this.#suspended = true;
          quietly(() => HkdfGuardLog.nativeKeyAccessSuspended(logger, key));
        }
        break;
      case Status.encryptionLimitReached:
        if (!this.#loggedEncryptionLimit) {
          this.#loggedEncryptionLimit = true;
          quietly(() => HkdfGuardLog.nativeEncryptionLimitReached(logger, key));
        }
        break;
      case Status.keyRotationRequired:
        if (!this.#loggedRotationRequired) {
          this.#loggedRotationRequired = true;
          quietly(() => HkdfGuardLog.nativeKeyRotationRequired(logger, key, this.#payload === undefined
            ? 'Deploy a new key file at a higher version.'
            : 'The ring rotates to a new ephemeral key.'));
        }
        break;
      case Status.payloadExpired:
        if (!this.#loggedPayloadExpired) {
          this.#loggedPayloadExpired = true;
          quietly(() => HkdfGuardLog.nativePayloadExpired(logger, key));
        }
        break;
    }
  }

  #enter(): boolean {
    if (this.#references <= 0) return false;
    this.#references++;
    return true;
  }

  #exit(): void {
    if (--this.#references === 0) this.#released = this.#releaseNativeKey();
  }

  // The last reference is gone: a native ephemeral key's session is ended now rather than at its
  // idle timeout, and its payload zeroed. A key file's session is the library's to end (spec §6.3).
  async #releaseNativeKey(): Promise<void> {
    const payload = this.#payload;
    if (payload === undefined) return;
    try {
      const status = await this.#native.releaseWrappedKey(this.serviceName, payload);
      if (status !== Status.ok) {
        const error = mapNativeStatus(status, 'open', this.#identity, this.#native);
        quietly(() => HkdfGuardLog.operationFailed(this.#logger, RELEASE_OPERATION, error));
      }
    } catch (error) {
      // Idle eviction ends the session anyway, and the payload is about to be gone.
      quietly(() => HkdfGuardLog.operationFailed(this.#logger, RELEASE_OPERATION, error));
    } finally {
      wipe(payload);
    }
  }
}

// The application's logger is run quietly: an exception from it must never replace the error a
// call is about to throw, nor fail a call that succeeded.
function quietly(action: () => void): void {
  try {
    action();
  } catch {
    // Deliberately ignored: see above.
  }
}
