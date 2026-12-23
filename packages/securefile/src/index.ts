/**
 * Reads a file only from where no untrusted account could have written or replaced it - the checks
 * the native library's hkdfguard_open_file makes on a key file, made in TypeScript - for secret
 * files, certificates and anything else that must come from a trusted location. The Node port of the
 * .NET HkdfGuard.SecureFile library. Key files themselves are opened by the native library alone
 * (@runsecure/hkdfguard-native); nothing here reads one.
 *
 * {@link readTrustedFile} reads a file with a caller-chosen size limit; {@link readTrustedFileWith}
 * hands contents that are themselves secret to a parser and zeroes them once it returns.
 * {@link KeyFileTrust} says who, besides the operating system's administrators, may have written the
 * file. It runs on Windows, Linux and Apple
 * silicon Macs with no native HkdfGuard library installed: on Linux and macOS the checks are Node's own fs calls
 * (lstat, readlink, open with O_NOFOLLOW, fstat) and each path's access control list - a POSIX ACL
 * on Linux, an extended ACL on macOS, either of which can let accounts write that the permission
 * bits don't show; on Windows they are Win32 calls - owner and DACL, reparse points, final path,
 * drive type. What Node can't do is done by this package's own small add-on
 * (native/hkdfguard_securefile.c), compiled by node-gyp when the package is installed: it needs
 * Python 3 and a C compiler on every platform.
 *
 * This package is standalone: it does not depend on, or load, the native library or its loader.
 */
export { readTrustedFile, readTrustedFileSync, readTrustedFileWith, verifyTrustedLocationSync } from './trustedfile.js';
export { KeyFileTrust, type KeyFileTrustOptions } from './trust.js';
export { FILE_TOO_LARGE, INVALID_KEY_FILE, KeyFileError, UnsupportedPlatformError } from './errors.js';
