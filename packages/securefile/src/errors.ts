import { HkdfGuardError } from '@runsecure/hkdfguard-abstractions';

/**
 * The code a key file that is not a wrapped key is refused with - the code the native interop
 * package's KeyFileRefusedError carries. Kept for callers that match on it.
 */
export const INVALID_KEY_FILE = 'ERR_HKDFGUARD_INVALID_KEY_FILE';

/**
 * The code a file {@link readTrustedFile} reads is refused with when it is longer than the caller's
 * limit - read no more than one byte past it.
 */
export const FILE_TOO_LARGE = 'ERR_HKDFGUARD_FILE_TOO_LARGE';

/**
 * A file {@link readTrustedFile} refused or could not read. `code` follows Node's fs errors:
 *
 * - 'ENOENT': the file, or a folder on its path, doesn't exist.
 * - 'EACCES': this account may not read it, or its location is not trusted - another account could
 *   have written or replaced it (the message says "is not trusted" and names what).
 * - ERR_HKDFGUARD_FILE_TOO_LARGE (readTrustedFile): it is longer than the limit the caller gave.
 * - 'EBUSY' (Windows): another process has it open for writing or without sharing it for reading,
 *   or holds an opportunistic lock on it that kept the open from returning.
 * - anything else: what the system reported ('EIO' when it reported nothing more specific).
 */
export class KeyFileError extends HkdfGuardError {
  constructor(
    code: string,
    /** The file's path, as given or as resolved - whichever the message names. */
    readonly path: string,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(code, message, options);
  }
}

/** Not Windows, Linux or an Apple silicon Mac - or, on Windows, the add-on was never built. */
export class UnsupportedPlatformError extends HkdfGuardError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('ERR_HKDFGUARD_UNSUPPORTED_PLATFORM', message, options);
  }
}
