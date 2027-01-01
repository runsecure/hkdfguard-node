import { aeadValueLength, AEAD_OVERHEAD } from '@runsecure/hkdfguard-abstractions';
import { NativeBinding } from './binding.js';
import { hostLibrary } from './host.js';
import {
  AEAD_MAX_PLAINTEXT_LENGTH, SECRET_MAX_LENGTH, SECRET_NAME_MAX_LENGTH, SECRET_WRAPPED_MAX_LENGTH, WRAPPED_MAX_LENGTH,
  type NativeCallResult, type NativeCapabilitySet, type NativeLibrary,
} from './library.js';

let cached: { library: NativeLibrary; binding: NativeBinding } | undefined;

/** The binding over the host's library, loading and verifying it on first use. */
function binding(): NativeBinding {
  const library = hostLibrary();
  if (cached?.library !== library) cached = { library, binding: new NativeBinding(library) };
  return cached.binding;
}

/**
 * The native HkdfGuard library for this operating system: the only way any HkdfGuard package calls
 * it. The library is loaded and verified on first use (see the platform loaders), and every
 * function is called through the add-on from that verified handle.
 *
 * Every method returns the native status, as `[status, written]`, rather than throwing for a native
 * failure; the higher-level packages (@runsecure/hkdfguard-native) decide what each status means
 * for them. Methods do throw InvalidArgumentError for an argument the native header calls invalid -
 * a string with a NUL or a lone surrogate, an output that shares memory with an input - before any
 * native call, and NativeContractError when a successful call reports writing more than its buffer;
 * the output is then zeroed, as it is on every status but OK. A method whose function group the
 * library lacks returns Status.notSupported without calling native code.
 *
 * No method copies a plaintext or a secret into memory of its own, except the asynchronous ones,
 * whose copies the add-on zeroes: the caller owns every buffer, and should zero what it no longer
 * needs.
 *
 * The in-memory calls (encrypt, decrypt and their wrapped forms, openSecretFile, unwrapSecret) are
 * synchronous. One that has to open or reopen a session - the first call for a key, or one after an
 * idle eviction or a key file change - does the whole open, a KEK operation, on the calling thread:
 * tens to hundreds of milliseconds on a TPM. generateAndWrapDek, encryptAsync,
 * encryptWrappedAsync and releaseWrappedKey run on libuv's thread pool instead.
 */
export const HkdfGuardNative = {
  /** HKDFGUARD_AEAD_OVERHEAD: the nonce (12 bytes) and tag (16 bytes) in every value. */
  AEAD_OVERHEAD,
  /** HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN: the largest plaintext encrypt takes. */
  AEAD_MAX_PLAINTEXT_LENGTH,
  /** HKDFGUARD_SECRET_MAX_LEN: the longest secret, in bytes. */
  SECRET_MAX_LENGTH,
  /** HKDFGUARD_SECRET_NAME_MAX_LEN: the longest secret name, in bytes. */
  SECRET_NAME_MAX_LENGTH,
  /** HKDFGUARD_SECRET_WRAPPED_MAX_LEN: a buffer this size always holds a protected-secret file's payload. */
  SECRET_WRAPPED_MAX_LENGTH,
  /** HKDFGUARD_WRAPPED_MAX_LEN: a buffer this size always holds a wrapped DEK. */
  WRAPPED_MAX_LENGTH,

  /**
   * HKDFGUARD_AEAD_VALUE_LEN(n): the characters in the base64 value of an n-byte plaintext, not
   * counting the NUL encrypt also writes. encrypt needs this plus one byte of output.
   */
  aeadValueLength(plaintextLength: number): number {
    return aeadValueLength(plaintextLength);
  },

  /** The function groups the loaded library exports (NativeCapabilities). Loads and verifies it on first use. */
  get capabilities(): NativeCapabilitySet {
    return binding().capabilities;
  },

  /** The verified path the library was loaded from. Loads it on first use. */
  get libraryPath(): string {
    return binding().libraryPath;
  },

  /** The library's version, major.minor.patch, where the platform records one. Loads it on first use. */
  get libraryVersion(): string | undefined {
    return binding().libraryVersion;
  },

  /**
   * hkdfguard_encrypt: encrypts `plaintext` under the key file's DEK, bound to `aad`. `value`
   * receives the base64 value as ASCII bytes and a NUL, so needs aeadValueLength(n) + 1 bytes; on
   * OK, `written` is the character count without the NUL.
   */
  encrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    return binding().encrypt(service, keyFilePath, algorithm, aad, plaintext, value);
  },

  /** hkdfguard_decrypt: authenticates and decrypts a base64 value (ASCII bytes, no NUL) into `plaintext`, which is zeroed on failure. */
  decrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    return binding().decrypt(service, keyFilePath, algorithm, aad, value, plaintext);
  },

  /** hkdfguard_encrypt_wrapped: encrypt with the DEK in `payload`. */
  encryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    return binding().encryptWrapped(service, payload, algorithm, aad, plaintext, value);
  },

  /** hkdfguard_decrypt_wrapped: decrypt with the DEK in `payload`. */
  decryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    return binding().decryptWrapped(service, payload, algorithm, aad, value, plaintext);
  },

  /** hkdfguard_encrypt off the event loop, over copies: for the call that opens a key file's session. */
  encryptAsync(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    return binding().encryptAsync(service, keyFilePath, algorithm, aad, plaintext, value);
  },

  /** hkdfguard_encrypt_wrapped off the event loop, over copies: for the call that opens a wrapped key's session. */
  encryptWrappedAsync(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    return binding().encryptWrappedAsync(service, payload, algorithm, aad, plaintext, value);
  },

  /**
   * hkdfguard_generate_and_wrap_dek, off the event loop: a new DEK, wrapped under the service's KEK.
   * `payload` should be WRAPPED_MAX_LENGTH bytes. The DEK never crosses the ABI, and the payload
   * isn't secret: it opens only through the service's KEK.
   */
  generateAndWrapDek(service: string, payload: Uint8Array): Promise<NativeCallResult> {
    return binding().generateAndWrapDek(service, payload);
  },

  /**
   * hkdfguard_wrapped_key_release, off the event loop: ends this identity's session for `payload`
   * now, wiping its keys, instead of at its idle timeout. OK also when there was none.
   */
  releaseWrappedKey(service: string, payload: Uint8Array): Promise<number> {
    return binding().releaseWrappedKey(service, payload);
  },

  /**
   * hkdfguard_open_secret_file: reads a protected-secret file (from `hkdfguard protect`) with the
   * native ownership, permission and key-file-root checks, without unwrapping it. `wrapped` should
   * be SECRET_WRAPPED_MAX_LENGTH bytes.
   */
  openSecretFile(path: string, wrapped: Uint8Array): NativeCallResult {
    return binding().openSecretFile(path, wrapped);
  },

  /**
   * hkdfguard_unwrap_secret: recovers a protected secret, bound to its service and secret name.
   * `secret` should be at least SECRET_MAX_LENGTH bytes.
   */
  unwrapSecret(service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): NativeCallResult {
    return binding().unwrapSecret(service, secretName, wrapped, secret);
  },

  /** What `status` means, with this platform's own advice where it has one; undefined for an unknown code. */
  describe(status: number): string | undefined {
    return binding().describe(status);
  },
} as const;

/** The binding the package's own users (hardening) call through. @internal */
export function hostBinding(): NativeBinding {
  return binding();
}
