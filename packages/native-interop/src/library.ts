import { UntrustedError } from './errors.js';
import type { LibraryHandle, NativeAddon } from './native.js';

/**
 * The function groups a loaded native library exports, found when it is bound. A group is present
 * only when every function in it is; a call into a missing group returns Status.notSupported
 * without reaching native code. The numbers are the .NET NativeCapabilities flags.
 */
export const NativeCapabilities = {
  none: 0,
  /** hkdfguard_encrypt and hkdfguard_decrypt (ADR-0003). */
  aead: 1,
  /**
   * hkdfguard_open_secret_file and hkdfguard_unwrap_secret: Linux only. On macOS and Windows a
   * certificate comes from the keychain or the certificate store, which need no password, so their
   * libraries never export this group.
   */
  secrets: 2,
  /** hkdfguard_harden_process_with_flags. */
  hardening: 4,
  /**
   * hkdfguard_generate_and_wrap_dek, hkdfguard_encrypt_wrapped, hkdfguard_decrypt_wrapped and
   * hkdfguard_wrapped_key_release (ADR-0005): native ephemeral keys.
   */
  wrapped: 8,
} as const;

/** A bitwise OR of {@link NativeCapabilities} values. */
export type NativeCapabilitySet = number;

/** HKDFGUARD_WRAPPED_MAX_LEN: a buffer this size always holds a wrapped DEK. */
export const WRAPPED_MAX_LENGTH = 284;

/** HKDFGUARD_SECRET_MAX_LEN: the longest protected secret, in bytes. */
export const SECRET_MAX_LENGTH = 256;

/** HKDFGUARD_SECRET_NAME_MAX_LEN: the longest secret name, in bytes. */
export const SECRET_NAME_MAX_LENGTH = 64;

/** HKDFGUARD_SECRET_WRAPPED_MAX_LEN: a buffer this size always holds a protected-secret file's payload. */
export const SECRET_WRAPPED_MAX_LENGTH = 510;

/** HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN: the largest plaintext encrypt takes. */
export const AEAD_MAX_PLAINTEXT_LENGTH = 1_610_612_705;

/**
 * hkdfguard_harden_process_with_flags' HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: fail unless no
 * other process of the same user can debug or inject into this one. Same bit on every platform.
 */
export const HARDEN_REQUIRE_PROTECTED_SIGNATURE = 0x1;

/** A native call's status and the count it reported (`*out_len`): [status, written]. */
export type NativeCallResult = [status: number, written: number];

/**
 * One platform's verified, loaded native HkdfGuard library: every function, identical in shape
 * across platforms, as are their status codes (see Status). The raw calls, with no checks of their
 * own - NativeBinding (binding.ts) holds every call to its rules, and is the only caller.
 *
 * The in-memory calls are synchronous and work on the caller's buffers; the ones that can reach a
 * KEK (generateAndWrapDek, the Async encrypts that open a session, releaseWrappedKey) run on libuv's
 * thread pool over the add-on's own copies.
 */
export interface NativeLibrary {
  /** The verified path the library was loaded from. */
  readonly path: string;
  /** Its version, major.minor.patch, where the platform records one. */
  readonly version: string | undefined;
  /** The function groups it exports: {@link NativeCapabilities}. */
  readonly capabilities: NativeCapabilitySet;

  encrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): NativeCallResult;
  decrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, value: Uint8Array, plaintext: Uint8Array): NativeCallResult;
  encryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): NativeCallResult;
  decryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, value: Uint8Array, plaintext: Uint8Array): NativeCallResult;
  openSecretFile(path: string, wrapped: Uint8Array): NativeCallResult;
  unwrapSecret(service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): NativeCallResult;

  generateAndWrapDek(service: string, payload: Uint8Array): Promise<NativeCallResult>;
  encryptAsync(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult>;
  encryptWrappedAsync(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult>;
  /** hkdfguard_wrapped_key_release's status. */
  releaseWrappedKey(service: string, payload: Uint8Array): Promise<number>;

  /** hkdfguard_harden_process_with_flags' status. */
  hardenProcess(flags: number): number;

  /** What a non-zero status means on this platform, or undefined if unknown. */
  describeStatus(status: number): string | undefined;
}

/** A verified, loaded library, called through the add-on. */
export class BoundNativeLibrary implements NativeLibrary {
  private constructor(
    private readonly native: NativeAddon,
    private readonly handle: LibraryHandle,
    readonly path: string,
    readonly version: string | undefined,
    readonly capabilities: NativeCapabilitySet,
    private readonly descriptions: ReadonlyMap<number, string>,
  ) {}

  /**
   * Binds the exports of a loaded, verified library, recording the function groups it has. A
   * library with none of them is not the HkdfGuard library at all, and is refused.
   */
  static bind(native: NativeAddon, handle: LibraryHandle, path: string, version: string | undefined,
    descriptions: ReadonlyMap<number, string>): BoundNativeLibrary {
    const capabilities = native.bind(handle);
    if (capabilities === NativeCapabilities.none) {
      throw new UntrustedError(`'${path}' exports none of the HkdfGuard functions; it is not the HkdfGuard native library.`);
    }
    return new BoundNativeLibrary(native, handle, path, version, capabilities, descriptions);
  }

  encrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    return this.native.encrypt(this.handle, service, keyFilePath, algorithm, aad, plaintext, value);
  }

  decrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    return this.native.decrypt(this.handle, service, keyFilePath, algorithm, aad, value, plaintext);
  }

  encryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): NativeCallResult {
    return this.native.encryptWrapped(this.handle, service, payload, algorithm, aad, plaintext, value);
  }

  decryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, value: Uint8Array, plaintext: Uint8Array): NativeCallResult {
    return this.native.decryptWrapped(this.handle, service, payload, algorithm, aad, value, plaintext);
  }

  openSecretFile(path: string, wrapped: Uint8Array): NativeCallResult {
    return this.native.openSecretFile(this.handle, path, wrapped);
  }

  unwrapSecret(service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): NativeCallResult {
    return this.native.unwrapSecret(this.handle, service, secretName, wrapped, secret);
  }

  generateAndWrapDek(service: string, payload: Uint8Array): Promise<NativeCallResult> {
    return this.native.generateAndWrapDek(this.handle, service, payload);
  }

  encryptAsync(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    return this.native.encryptAsync(this.handle, service, keyFilePath, algorithm, aad, plaintext, value);
  }

  encryptWrappedAsync(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult> {
    return this.native.encryptWrappedAsync(this.handle, service, payload, algorithm, aad, plaintext, value);
  }

  async releaseWrappedKey(service: string, payload: Uint8Array): Promise<number> {
    const [status] = await this.native.releaseWrappedKey(this.handle, service, payload);
    return status;
  }

  hardenProcess(flags: number): number {
    return this.native.hardenProcess(this.handle, flags);
  }

  describeStatus(status: number): string | undefined {
    return this.descriptions.get(status);
  }
}
