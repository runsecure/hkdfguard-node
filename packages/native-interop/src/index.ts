/**
 * The verified loader and binding for the operating system's native HkdfGuard library - the Node
 * port of the .NET HkdfGuard.Native.Interop library, and the only package that calls it.
 * Applications use @runsecure/hkdfguard-native, whose crypto provider factory is built on this
 * package; use this one directly only for process hardening, the macOS per-user install, and the
 * raw calls and status table of {@link HkdfGuardNative}.
 *
 * The native library holds every DEK on a host - a key file's, or a native ephemeral key's - in
 * protected memory of its own, and receives every plaintext an application encrypts under one. So
 * it is never found by a search: it is loaded only from its fixed install location, after verifying
 * path ownership and permissions, the platform code signature (Authenticode on Windows, Developer ID
 * on macOS), its version (0.9.4 or later), the dynamic linker's environment and - after loading -
 * which file was actually mapped. On Linux, which has no platform code signature, a release's
 * authenticity is verified with Sigstore/cosign when the package is installed. Any failed check
 * throws UntrustedError; there is no fallback and no override. On macOS a per-user install,
 * ~/.hkdfguard/v1, is used only when there is no system-wide one and the application has called
 * allowMacUserInstall() first: it can't be defended against another process of the same user.
 *
 * The library is called through this package's own native add-on (native/hkdfguard_native.c),
 * compiled by node-gyp at install.
 */
export { HkdfGuardNative } from './hkdfguardnative.js';
export {
  AEAD_MAX_PLAINTEXT_LENGTH, NativeCapabilities, SECRET_MAX_LENGTH, SECRET_NAME_MAX_LENGTH, SECRET_WRAPPED_MAX_LENGTH, WRAPPED_MAX_LENGTH,
  type NativeCallResult, type NativeCapabilitySet,
} from './library.js';
export { allowMacUserInstall, hardenProcess, type ProcessHardeningOptions } from './hardening.js';
export { NativeSessionMemory } from './sessionmemory.js';
export {
  INVALID_KEY_FILE, isFileStatus, keyFileErrorCode, KeyFileRefusedError, NativeContractError, NotInstalledError, StatusError,
  UnsupportedPlatformError, UntrustedError, WorkingSetError,
} from './errors.js';
export { Status } from './status.js';
