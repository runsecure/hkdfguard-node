/**
 * The verified loader and binding for the operating system's native HkdfGuard library - the Node
 * port of the .NET HkdfGuard.Native.Interop library. Applications use @runsecure/hkdfguard-native,
 * which builds its crypto provider factory on this package; use this one directly only for process
 * hardening, the macOS per-user install, and the status table.
 *
 * The native library holds every DEK and does every encryption under it, so it is never found by a
 * search: it is loaded only from its fixed install location, after verifying path ownership and
 * permissions, the platform code signature (Authenticode on Windows, Developer ID on macOS), the
 * dynamic linker's environment and - after loading - which file was actually mapped. On Linux, which
 * has no platform code signature, a release's authenticity is verified with Sigstore/cosign when the
 * package is installed. Any failed check throws UntrustedError; there is no fallback and no
 * override. On macOS a per-user install, ~/.hkdfguard/v1, is used only when there is no system-wide
 * one and the application has called allowMacUserInstall() first: it can't be defended against
 * another process of the same user.
 *
 * The library is called through this package's own native add-on (native/hkdfguard_native.c),
 * compiled by node-gyp at install.
 */
export { DEK_LENGTH, allowMacUserInstall, hardenProcess, type ProcessHardeningOptions } from './wrapper.js';
export { MAX_WRAPPED_KEY_BYTES } from './library.js';
export { KeyFileRefusedError, NotInstalledError, StatusError, UnsupportedPlatformError, UntrustedError } from './errors.js';
export { Status, WRAPPED_DEK_LENGTHS } from './status.js';
