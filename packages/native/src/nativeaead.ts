import { HkdfGuardNative, type NativeCallResult, type NativeCapabilitySet } from '@runsecure/hkdfguard-native-interop';

/**
 * The native calls this package makes: HkdfGuardNative's AEAD, wrapped-key and secrets groups. A
 * type of its own only so the unit tests can stand a fake in for the library; in production it is
 * HkdfGuardNative itself, unchanged.
 *
 * Every member that reaches the library loads and verifies it on first use, so may throw the
 * loader's errors (NotInstalledError, UntrustedError, UnsupportedPlatformError).
 */
export interface NativeAead {
  readonly capabilities: NativeCapabilitySet;

  encrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult;
  decrypt(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult;
  encryptAsync(service: string, keyFilePath: string, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult>;

  generateAndWrapDek(service: string, payload: Uint8Array): Promise<NativeCallResult>;
  encryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): NativeCallResult;
  decryptWrapped(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, value: Uint8Array, plaintext: Uint8Array): NativeCallResult;
  encryptWrappedAsync(service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array | undefined, plaintext: Uint8Array, value: Uint8Array): Promise<NativeCallResult>;
  releaseWrappedKey(service: string, payload: Uint8Array): Promise<number>;

  openSecretFile(path: string, wrapped: Uint8Array): NativeCallResult;
  unwrapSecret(service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): NativeCallResult;

  describe(status: number): string | undefined;
}

/** The installed native library. */
export const installedNative: NativeAead = HkdfGuardNative;
