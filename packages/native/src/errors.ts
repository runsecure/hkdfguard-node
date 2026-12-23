import {
  aeadAlgorithmName, AuthenticationFailedError, EncryptionLimitReachedError, HkdfGuardError, KeyAccessSuspendedError,
  UnsupportedPlatformError, type AeadAlgorithm,
} from '@runsecure/hkdfguard-abstractions';
import { KeyFileRefusedError, Status } from '@runsecure/hkdfguard-native-interop';
import type { NativeAead } from './nativeaead.js';

/**
 * A native key the library refused to use, for any reason without an error class of its own: no KEK
 * for the service, a policy limit, a wrapped DEK that failed authentication, a key past its maximum
 * age, a key file that could not be reopened during a call, and so on. The message says which key
 * (its service and file, or "native ephemeral key") and what the library said; `status` is the native
 * status (see Status in @runsecure/hkdfguard-native-interop) and `description` its meaning.
 */
export class NativeKeyError extends HkdfGuardError {
  constructor(
    message: string,
    readonly status: number,
    readonly description: string | undefined,
    options?: { cause?: unknown },
  ) {
    super('ERR_HKDFGUARD_NATIVE_KEY', message, options);
  }
}

/**
 * What every message names: the service, and the key file, "native ephemeral key", or the
 * protected-secret file and its secret's name.
 */
export class NativeKeyIdentity {
  constructor(
    readonly serviceName: string,
    /** The key file's or protected-secret file's path; undefined for a native ephemeral key. */
    readonly keyFilePath: string | undefined,
    /** The key's algorithm; undefined for a protected-secret file. */
    readonly algorithm: AeadAlgorithm | undefined,
    readonly secretName?: string,
  ) {}

  /** A protected-secret file (hkdfguard protect): it has no algorithm. */
  static forSecret(serviceName: string, path: string, secretName: string): NativeKeyIdentity {
    return new NativeKeyIdentity(serviceName, path, undefined, secretName);
  }

  toString(): string {
    if (this.secretName !== undefined) {
      return `Protected-secret file '${this.keyFilePath}' (secret '${this.secretName}') of service '${this.serviceName}'`;
    }
    return this.keyFilePath === undefined
      ? `The native ephemeral key of service '${this.serviceName}'`
      : `Key file '${this.keyFilePath}' of service '${this.serviceName}'`;
  }

  /** The algorithm's name, for messages. */
  get algorithmName(): string {
    return this.algorithm === undefined ? 'no algorithm' : aeadAlgorithmName(this.algorithm);
  }
}

/** When a status arrived: opening a key (the probe), or a call on a key already open. */
export type NativePhase = 'open' | 'encrypt' | 'decrypt';

// Which folders are allowed differs by platform; the library's description, in the detail that
// follows, names this platform's setting and defaults.
export const OUTSIDE_ROOTS_ADVICE =
  'The file is not beneath a folder the native policy allows key files in; move it beneath one, or add its folder to the policy.';

/**
 * What fixes memoryProtectionFailed on Windows when SessionUseVbsEnclave is not set: the library
 * locks 28 KiB per session (4 KiB more once per process) with VirtualLock, which the process's
 * minimum working set limits, and leaves raising it to the host - NativeSessionMemory.reserve.
 */
export const WINDOWS_WORKING_SET_ADVICE =
  " On Windows this usually means the process's minimum working set is too small for the sessions it holds: before the first session, call NativeSessionMemory.reserve(sessions) from @runsecure/hkdfguard-native-interop with the sessions the process holds at once (SessionMaxSessions plus the native ephemeral keys held), which raises it by 4 KiB plus 28 KiB per session, or set SessionUseVbsEnclave.";

/**
 * A native policy setting as this platform's policy spells it: Linux's policy.toml (`linux`), the
 * macOS policy (`macOs`), or the Windows HKLM\Software\Policies\HkdfGuard values (`windows`, where
 * they differ from macOS').
 */
export function policySetting(linux: string, macOs: string, windows?: string, platform: NodeJS.Platform = process.platform): string {
  if (platform === 'linux') return linux;
  if (platform === 'win32') return windows ?? macOs;
  return macOs;
}

const STATUS_NAMES = new Map<number, string>(Object.entries(Status).map(([name, code]) => [code, name]));

/** "description (native status name, code)", or just the parenthesis when the library has no description. */
export function nativeDetail(status: number, native: NativeAead): string {
  let description: string | undefined;
  try {
    description = native.describe(status);
  } catch {
    description = undefined;
  }
  const code = `(native status ${STATUS_NAMES.get(status) ?? 'unknown'}, ${status})`;
  return description === undefined ? code : `${description} ${code}`;
}

function describeQuietly(status: number, native: NativeAead): string | undefined {
  try {
    return native.describe(status);
  } catch {
    return undefined;
  }
}

/**
 * The error spec §11 gives a native status. Every message names the service and the key (its file,
 * or "native ephemeral key") and adds the library's own description. No message carries plaintext,
 * AAD, a value, a payload or a secret.
 *
 * - A file status (-32..-40) while opening is a KeyFileRefusedError, with Node's fs code (ENOENT,
 *   EACCES, ERR_HKDFGUARD_INVALID_KEY_FILE, EIO). During a call it comes from a reopen, and is a
 *   NativeKeyError whose cause is that KeyFileRefusedError.
 * - sessionSuspended is a KeyAccessSuspendedError.
 * - encryptionLimitReached and keyRotationRequired are EncryptionLimitReachedError, so a ring
 *   rotates an ephemeral key early; values under the key still decrypt.
 * - ciphertextAuthFailed is an AuthenticationFailedError.
 * - algorithmUnsupported while opening, and notSupported, are UnsupportedPlatformError.
 * - Everything else is a NativeKeyError.
 */
export function mapNativeStatus(status: number, phase: NativePhase, key: NativeKeyIdentity, native: NativeAead, platform: NodeJS.Platform = process.platform): Error {
  const open = phase === 'open';
  const description = describeQuietly(status, native);
  const detail = nativeDetail(status, native);
  const file = key.secretName === undefined ? 'key file' : 'protected-secret file';
  const failed = (message: string, options?: { cause?: unknown }): NativeKeyError => new NativeKeyError(message, status, description, options);

  // A file status during an operation comes from a reopen: wrapped, so code that catches
  // NativeKeyError around encrypt keeps working.
  const fileError = (message: string): Error => {
    const refused = new KeyFileRefusedError(key.keyFilePath ?? '', status, description, message);
    return open ? refused : failed(`${key} could not be reopened. ${message}`, { cause: refused });
  };

  switch (status) {
    case Status.fileNotFound:
      return fileError(`${key}: the ${file} was not found. ${detail}`);
    case Status.fileAccessDenied:
    case Status.fileUntrusted:
      return fileError(`${key}: the ${file} was refused. ${detail}`);
    case Status.fileOutsideRoots:
      return fileError(`${key}: ${OUTSIDE_ROOTS_ADVICE} ${detail}`);
    case Status.fileTooShort:
    case Status.fileTooLong:
    case Status.filePlaintextKey:
    case Status.fileMalformed:
      return fileError(`${key}: the ${file} is not a valid ${file}. ${detail}`);
    case Status.fileIo:
      return fileError(`${key}: the ${file} could not be read. ${detail}`);

    case Status.sessionSuspended:
      return new KeyAccessSuspendedError(
        `Key access is suspended: the native library could not refresh ${key} and its policy fails closed; see the native audit log. ${detail}`);
    case Status.sessionLimitReached: {
      const limit = key.keyFilePath === undefined
        ? policySetting('[session] max_wrapped_sessions', 'SessionMaxWrappedSessions', undefined, platform)
        : policySetting('[session] max_sessions', 'SessionMaxSessions', undefined, platform);
      return failed(`${key}: the native policy's ${limit} is reached, so no session could be opened for it. ${detail}`);
    }
    case Status.encryptionLimitReached:
      return new EncryptionLimitReachedError(`${key} has reached its encryption limit; values under it still decrypt. ${detail}`);
    case Status.keyRotationRequired:
      return new EncryptionLimitReachedError(
        `${key} has passed the native policy's ${policySetting('[payloads] encrypt_max_age_seconds', 'PayloadEncryptMaxAgeSeconds', undefined, platform)} and no longer encrypts; values under it still decrypt. ${detail}`);
    case Status.payloadExpired:
      return failed(
        `${key} has passed the native policy's ${policySetting('[payloads] max_age_seconds', 'PayloadMaxAgeSeconds', undefined, platform)}, or its DEK is dated in the future. ${detail}`);

    case Status.algorithmUnsupported: {
      const message = `${key}: the native library can't use ${key.algorithmName}. ${detail}`;
      return open ? new UnsupportedPlatformError(message) : failed(message);
    }
    case Status.ciphertextMalformed:
      return failed(`${key}: the native library refused a value as malformed; this is a bug. ${detail}`);
    case Status.ciphertextAuthFailed:
      return new AuthenticationFailedError(
        `${key}: the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK than this key's (${key.algorithmName}).`);

    case Status.payloadAuthFailed:
      return failed(`${key}: the wrapped DEK failed authentication under the service's KEK. ${detail}`);
    case Status.payloadMalformed:
    case Status.payloadUnsupported:
    case Status.kekFingerprintMismatch:
      return failed(`${key}: the native library refused the wrapped DEK. ${detail}`);
    case Status.kekNotFound:
      return failed(`${key}: no KEK is provisioned for service '${key.serviceName}' (hkdfguard provision). ${detail}`);
    case Status.kekAccessDenied:
      return failed(`${key}: this identity may not use the KEK of service '${key.serviceName}'. ${detail}`);
    case Status.memoryProtectionFailed: {
      const setting = policySetting('require_locked_memory / use_secretmem', 'SessionRequireLockedMemory', 'SessionRequireLockedMemory / SessionUseVbsEnclave', platform);
      const advice = platform === 'win32' ? WINDOWS_WORKING_SET_ADVICE : '';
      return failed(`${key}: the native library could not protect the key's memory, as the policy's ${setting} demand.${advice} ${detail}`);
    }

    case Status.notSupported:
      return new UnsupportedPlatformError(`${key}: the installed native library lacks the functions this needs. ${detail}`);
    case Status.invalidArgument:
    case Status.bufferTooSmall:
      return failed(`${key}: the native library refused the call's arguments; this is a bug in the binding. ${detail}`);
    default:
      return failed(`${key}: the native library failed. ${detail}`);
  }
}

/**
 * NativeSecretSource's column of §11: a file status unwrapped, as when a key file is opened, and a
 * failed authentication explained for a secret.
 */
export function mapSecretStatus(status: number, secret: NativeKeyIdentity, native: NativeAead, platform: NodeJS.Platform = process.platform): Error {
  if (status === Status.payloadAuthFailed) {
    return new NativeKeyError(
      `${secret}: the secret could not be unwrapped - wrong service or secret name, or the file was altered. ${nativeDetail(status, native)}`,
      status, describeQuietly(status, native));
  }
  return mapNativeStatus(status, 'open', secret, native, platform);
}
