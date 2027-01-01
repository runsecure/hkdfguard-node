import { HkdfGuardError } from '@runsecure/hkdfguard-abstractions';
import { Status } from './status.js';

/** The native HkdfGuard library is not installed at any location it is loaded from. */
export class NotInstalledError extends HkdfGuardError {
  constructor(message: string) {
    super('ERR_HKDFGUARD_NATIVE_NOT_INSTALLED', message);
  }
}

/**
 * The installed library, its location, its dependencies, or the process environment failed
 * verification, so the library was not loaded.
 */
export class UntrustedError extends HkdfGuardError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('ERR_HKDFGUARD_NATIVE_UNTRUSTED', message, options);
  }
}

/**
 * A platform (OS, architecture or OS version, or a missing native add-on build) the native library
 * can't be used on, or an operation it doesn't offer.
 */
export class UnsupportedPlatformError extends HkdfGuardError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('ERR_HKDFGUARD_NATIVE_UNSUPPORTED_PLATFORM', message, options);
  }
}

/**
 * A native call that returned a non-zero status. Every platform shares one status table (see
 * Status); `description` is what `status` means here, or undefined when unknown.
 */
export class StatusError extends HkdfGuardError {
  constructor(
    /** What was being done: "process hardening", say. */
    readonly operation: string,
    /** The service name the operation ran under; undefined for process hardening. */
    readonly service: string | undefined,
    readonly status: number,
    readonly description: string | undefined,
  ) {
    const meaning = description === undefined ? '' : ` (${description})`;
    super('ERR_HKDFGUARD_NATIVE_STATUS', service === undefined
      ? `Native ${operation} failed with status ${status}${meaning}.`
      : `Native ${operation} failed for service '${service}' with status ${status}${meaning}.`);
  }
}

/**
 * The native library broke its own contract: a call that succeeded reported writing more than the
 * buffer it was given, or less than nothing. The output was zeroed and the result discarded.
 */
export class NativeContractError extends HkdfGuardError {
  constructor(message: string) {
    super('ERR_HKDFGUARD_NATIVE_CONTRACT', message);
  }
}

/**
 * The `code` a refused key file or protected-secret file carries, chosen as Node's fs errors would
 * report the same problem: 'ENOENT' for a missing file or folder, 'EACCES' for a file this account
 * may not read, whose path is not trusted, or that lies outside the policy's key file roots,
 * ERR_HKDFGUARD_INVALID_KEY_FILE for a file of the wrong size, one holding what looks like an
 * unwrapped key, or one that is not a wrapped payload, and 'EIO' for anything else.
 */
export function keyFileErrorCode(status: number): string {
  switch (status) {
    case Status.fileNotFound: return 'ENOENT';
    case Status.fileAccessDenied:
    case Status.fileUntrusted:
    case Status.fileOutsideRoots: return 'EACCES';
    case Status.fileTooShort:
    case Status.fileTooLong:
    case Status.filePlaintextKey:
    case Status.fileMalformed: return INVALID_KEY_FILE;
    default: return 'EIO';
  }
}

/** The code of a key file the native library refused as not a valid key file. */
export const INVALID_KEY_FILE = 'ERR_HKDFGUARD_INVALID_KEY_FILE';

/** Whether `status` is one of the native library's file statuses (hkdfguard_open_file's, -32..-40). */
export function isFileStatus(status: number): boolean {
  return status <= Status.fileNotFound && status >= Status.fileOutsideRoots;
}

/**
 * A key file or protected-secret file the native library refused. `code` follows Node's fs errors
 * (see {@link keyFileErrorCode}); `status` and `description` are the native status and its meaning.
 * Only the native library ever reads such a file: this process handles its path as a string.
 */
export class KeyFileRefusedError extends HkdfGuardError {
  constructor(
    /** The file's path, as given. */
    readonly path: string,
    readonly status: number,
    readonly description: string | undefined,
    message?: string,
  ) {
    super(keyFileErrorCode(status),
      message ?? `Key file '${path}' was refused by the native library with status ${status} (${description ?? 'unknown status'}).`);
  }
}

/**
 * `error` unchanged if it is already one of this package's loader errors, otherwise wrapped in an
 * {@link UntrustedError}: any failure while verifying the library - a path that couldn't be
 * examined, say - is a reason not to load it.
 */
export function classify(error: unknown): Error {
  if (error instanceof NotInstalledError || error instanceof UntrustedError || error instanceof UnsupportedPlatformError) {
    return error;
  }
  const message = error instanceof Error ? error.message : String(error);
  return new UntrustedError(message, { cause: error });
}

/**
 * Windows refused to read or raise this process's working set for the native library's locked
 * session memory (see NativeSessionMemory.reserve). `windowsError` is Windows' error code - 1314,
 * ERROR_PRIVILEGE_NOT_HELD, when the account lacks "Increase a process working set".
 */
export class WorkingSetError extends HkdfGuardError {
  constructor(
    /** The Windows function that failed: GetProcessWorkingSetSizeEx or SetProcessWorkingSetSizeEx. */
    readonly operation: string,
    /** Windows' error code (GetLastError). */
    readonly windowsError: number,
  ) {
    super('ERR_HKDFGUARD_NATIVE_WORKING_SET',
      `${operation} could not raise the working set for the native library's locked session memory: Windows error ${windowsError}.`);
  }
}
