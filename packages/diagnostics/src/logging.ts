import { AttributeNames } from './names.js';

/**
 * Where HkdfGuard writes log entries. `console` satisfies it, and so does any logger with
 * level-named methods taking a message and an attributes object (wrap loggers whose argument order
 * differs, such as pino's). Every method is optional; a missing level is simply not logged.
 */
export interface Logger {
  debug?(message: string, attributes: Record<string, unknown>): void;
  info?(message: string, attributes: Record<string, unknown>): void;
  warn?(message: string, attributes: Record<string, unknown>): void;
  error?(message: string, attributes: Record<string, unknown>): void;
}

/** Log entry attribute keys. Event ids and names match the other ports'. */
export const LogKeys = {
  eventId: 'event.id',
  eventName: 'event.name',
  error: 'error',
  level: 'log.level',
  /** The key a native-key event is about: its version and key file, never its payload. */
  key: 'hkdfguard.key',
} as const;

type Level = 'debug' | 'info' | 'warn' | 'error' | 'critical';

/**
 * Writes one entry. The message is built only when `logger` has the level, so an absent logger
 * or level costs nothing. Critical entries go to `error`, marked with {@link LogKeys.level}.
 */
function logEvent(
  logger: Logger | undefined,
  level: Level,
  eventId: number,
  eventName: string,
  message: () => string,
  attributes: Record<string, unknown>,
  error?: unknown,
): void {
  const method = logger?.[level === 'critical' ? 'error' : level];
  if (method === undefined) {
    return;
  }
  const entry: Record<string, unknown> = { [LogKeys.eventId]: eventId, [LogKeys.eventName]: eventName, ...attributes };
  if (level === 'critical') {
    entry[LogKeys.level] = 'critical';
  }
  if (error !== undefined) {
    entry[LogKeys.error] = error;
  }
  method.call(logger, message(), entry);
}

/**
 * Structured-log helpers shared by every component that accepts an optional {@link Logger}.
 * `sensitiveOperationLogged` is only worth calling when sensitive logging is enabled, while
 * `operationFailed` is unconditional - failures are always worth logging.
 */
export const HkdfGuardLog = {
  /** Debug: `operationName` completed for `name`. */
  sensitiveOperationLogged(logger: Logger | undefined, operationName: string, name: string): void {
    logEvent(logger, 'debug', 1, 'SensitiveOperationLogged', () => `${operationName} completed for ${name}.`, {
      [AttributeNames.operationName]: operationName,
      [AttributeNames.name]: name,
    });
  },

  /** Error: `operationName` failed with `error`. */
  operationFailed(logger: Logger | undefined, operationName: string, error: unknown): void {
    logEvent(logger, 'error', 2, 'OperationFailed', () => `${operationName} failed.`, {
      [AttributeNames.operationName]: operationName,
    }, error);
  },

  /** Info: a scheduled rotation added a fresh ephemeral key, which is now current. */
  ephemeralKeyRotated(logger: Logger | undefined, keyVersion: number): void {
    logEvent(logger, 'info', 6, 'EphemeralKeyRotated',
      () => `Ephemeral key rotated: version ${keyVersion} is now current.`,
      { [AttributeNames.keyVersion]: keyVersion });
  },

  /** Error: a scheduled rotation could not add a key; the current version stays in use. */
  ephemeralKeyRotationFailed(logger: Logger | undefined, keyVersion: number, error: unknown): void {
    logEvent(logger, 'error', 7, 'EphemeralKeyRotationFailed',
      () => `Ephemeral key rotation failed; version ${keyVersion} stays current until the next attempt.`,
      { [AttributeNames.keyVersion]: keyVersion }, error);
  },

  /** Info: a superseded ephemeral key's retention ran out; it was removed and zeroed. */
  ephemeralKeyRetired(logger: Logger | undefined, keyVersion: number): void {
    logEvent(logger, 'info', 8, 'EphemeralKeyRetired',
      () => `Ephemeral key retired: version ${keyVersion} has been removed and its key zeroed; values encrypted under it no longer decrypt.`,
      { [AttributeNames.keyVersion]: keyVersion });
  },

  /** Error: a retired ephemeral key was removed from the ring but closing it failed. */
  ephemeralKeyRetirementFailed(logger: Logger | undefined, keyVersion: number, error: unknown): void {
    logEvent(logger, 'error', 9, 'EphemeralKeyRetirementFailed',
      () => `Ephemeral key version ${keyVersion} was removed from the ring, but disposing it failed.`,
      { [AttributeNames.keyVersion]: keyVersion }, error);
  },

  /** Warning: a key crossed the warning threshold of its encryption budget; rotate it before the limit. */
  encryptionBudgetWarning(logger: Logger | undefined, encryptionCount: number, encryptionLimit: number): void {
    logEvent(logger, 'warn', 10, 'EncryptionBudgetWarning',
      () => `This key has performed ${encryptionCount} encryptions of its ${encryptionLimit} limit; rotate it before the limit, when it stops encrypting.`,
      { [AttributeNames.encryptionCount]: encryptionCount, [AttributeNames.encryptionLimit]: encryptionLimit });
  },

  /**
   * Info: the current ephemeral key refused to encrypt - its encryption budget, or the native
   * policy's encrypt_max_age_seconds, ran out - so an early rotation has started ahead of the
   * schedule. EphemeralKeyRotated or EphemeralKeyRotationFailed follows. Event 14 in every port;
   * events 11 and 12 (the removed key-file age events) are not reused.
   */
  ephemeralKeyRotationStarted(logger: Logger | undefined, keyVersion: number, reason: string): void {
    logEvent(logger, 'info', 14, 'EphemeralKeyRotationStarted',
      () => `Early ephemeral key rotation started: version ${keyVersion} can no longer encrypt (${reason}).`,
      { [AttributeNames.keyVersion]: keyVersion });
  },

  // Events 15-19: a native key's state, logged by the native crypto provider - once per change,
  // never per call. The native library audits each of these too. `key` describes the key (its
  // version and key file, never its payload).

  /** Critical: the native library suspended access to a key; every call fails until a refresh succeeds. */
  nativeKeyAccessSuspended(logger: Logger | undefined, key: string): void {
    logEvent(logger, 'critical', 15, 'NativeKeyAccessSuspended',
      () => `Key access suspended for ${key}: the native library could not refresh it and its policy fails closed. Calls fail until a refresh succeeds; see the native audit log.`,
      { [LogKeys.key]: key });
  },

  /** Info: a call under a key the native library had suspended succeeded again. */
  nativeKeyAccessResumed(logger: Logger | undefined, key: string): void {
    logEvent(logger, 'info', 16, 'NativeKeyAccessResumed', () => `Key access resumed for ${key}.`, { [LogKeys.key]: key });
  },

  /** Error: a native key reached its encryption budget: it no longer encrypts, and still decrypts. */
  nativeEncryptionLimitReached(logger: Logger | undefined, key: string): void {
    logEvent(logger, 'error', 17, 'NativeEncryptionLimitReached',
      () => `${key} has reached its encryption limit: it no longer encrypts; values under it still decrypt.`,
      { [LogKeys.key]: key });
  },

  /** Critical: a native key passed the policy's encrypt_max_age_seconds: it no longer encrypts, and still decrypts. */
  nativeKeyRotationRequired(logger: Logger | undefined, key: string, remedy: string): void {
    logEvent(logger, 'critical', 18, 'NativeKeyRotationRequired',
      () => `${key} has passed the native policy's encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. ${remedy}`,
      { [LogKeys.key]: key });
  },

  /** Critical: a native key is past the policy's max_age_seconds, or dated in the future: it neither encrypts nor decrypts. */
  nativePayloadExpired(logger: Logger | undefined, key: string): void {
    logEvent(logger, 'critical', 19, 'NativePayloadExpired',
      () => `${key} has passed the native policy's max_age_seconds, or its DEK is dated in the future: it no longer encrypts or decrypts.`,
      { [LogKeys.key]: key });
  },
};
