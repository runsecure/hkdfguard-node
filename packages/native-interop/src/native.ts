import { UnsupportedPlatformError } from './errors.js';

/** An opaque handle to a library the add-on mapped. */
export type LibraryHandle = { readonly __brand: 'hkdfguard-native-library' };

/** What native/hkdfguard_native.c exports; the platform-specific members exist only on their platform. */
export interface NativeAddon {
  load(path: string): LibraryHandle;
  unload(library: LibraryHandle): void;
  /** Resolves the exports, returning the function groups the library has (NativeCapabilities bits). */
  bind(library: LibraryHandle): number;
  encrypt(library: LibraryHandle, service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): [number, number];
  decrypt(library: LibraryHandle, service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, value: Uint8Array, plaintext: Uint8Array): [number, number];
  encryptWrapped(library: LibraryHandle, service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): [number, number];
  decryptWrapped(library: LibraryHandle, service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, value: Uint8Array, plaintext: Uint8Array): [number, number];
  openSecretFile(library: LibraryHandle, path: string, wrapped: Uint8Array): [number, number];
  unwrapSecret(library: LibraryHandle, service: string, secretName: string, wrapped: Uint8Array, secret: Uint8Array): [number, number];
  generateAndWrapDek(library: LibraryHandle, service: string, payload: Uint8Array): Promise<[number, number]>;
  encryptAsync(library: LibraryHandle, service: string, keyFilePath: string, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): Promise<[number, number]>;
  encryptWrappedAsync(library: LibraryHandle, service: string, payload: Uint8Array, algorithm: number, aad: Uint8Array, plaintext: Uint8Array, value: Uint8Array): Promise<[number, number]>;
  releaseWrappedKey(library: LibraryHandle, service: string, payload: Uint8Array): Promise<[number, number]>;
  /** hkdfguard_harden_process_with_flags(flags): its status. */
  hardenProcess(library: LibraryHandle, flags: number): number;
  symbolImagePath?(library: LibraryHandle, symbol: string): string | null;
  loadedPath?(soname: string): string | null;
  /** macOS: SecStaticCodeCheckValidity's OSStatus; `enforceRevocation` adds kSecCSEnforceRevocationChecks. */
  checkCodeSignature?(path: string, requirement: string, enforceRevocation?: boolean): number;
  productVersion?(): string;
  /** macOS: the effective user's home folder from the account database, never $HOME; null if none. */
  accountHome?(): string | null;
  /** macOS: who an allow entry of the path's own extended ACL gives a write-type right; or the errno. */
  aclWriteGrants?(path: string): { kind: 'user' | 'group' | 'unknown'; id: number }[] | number;
  /** macOS: whether dyld's shared cache holds an image at `path` (_dyld_shared_cache_contains_path). */
  inSharedCache?(path: string): boolean;
  /** macOS: the path dyld gives each image loaded into this process. */
  loadedImageNames?(): string[];
  /** macOS: the mach header and load commands of the image `symbol` was mapped from, read from memory; null if unknown or over `limit` bytes. */
  mappedLoadCommands?(library: LibraryHandle, symbol: string, limit: number): Uint8Array | null;
  programFilesPath?(): string;
  fileAttributes?(path: string): number;
  /** Windows: [major, minor, patch] from the file's version resource, or null if it has none. */
  fileVersion?(path: string): [number, number, number] | null;
  securityDescriptor?(path: string): { owner: string; daclAbsent: boolean; aces: { type: number; flags: number; mask: number; sid: string }[] };
  describeSid?(sid: string): string;
  verifiedSigner?(path: string): { subject: string; ekus: string[]; rootCertificate: Uint8Array } | { status: number } | { error: string };
  /** WinVerifyTrust's HRESULT for a revocation-checking pass over `path` (network allowed). */
  revocationStatus?(path: string): number;
  /** Windows: this process's [minimum, maximum, flags] (GetProcessWorkingSetSizeEx), or Windows' error code. */
  workingSetSize?(): [bigint, bigint, number] | number;
  /** Windows: SetProcessWorkingSetSizeEx for this process; 0, or Windows' error code. */
  setWorkingSetSize?(minimum: bigint, maximum: bigint, flags: number): number;
}

let addon: NativeAddon | undefined;

/**
 * The compiled add-on, loaded on first use. It is built from this package's own C source by
 * node-gyp at install time; a build that failed (no C toolchain) is reported here.
 */
export function nativeAddon(): NativeAddon {
  if (addon === undefined) {
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      addon = require('../build/Release/hkdfguard_native.node') as NativeAddon;
    } catch (error) {
      throw new UnsupportedPlatformError(
        'The native add-on of @runsecure/hkdfguard-native-interop is not built. It is compiled at install by node-gyp, which needs Python 3 and a C compiler (Visual Studio Build Tools on Windows); install them and run "npm rebuild @runsecure/hkdfguard-native-interop".',
        { cause: error });
    }
  }
  return addon;
}
