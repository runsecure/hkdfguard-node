import { InvalidArgumentError, InvalidCacheNameError, InvalidConfigurationKeyError, InvalidServiceNameError } from './errors.js';

/**
 * The AEAD a data encryption key is used with. Each DEK has exactly one, for its whole life: a key
 * ring resolves it once per key version, and a value's key version therefore decides its algorithm.
 * Nothing in a stored value says which algorithm made it. The numbers are the native library's
 * HKDFGUARD_AEAD_* constants, identical in every port.
 *
 * - `Aes256Gcm` (1): AES-256-GCM, keyed by the DEK itself.
 * - `ChaCha20Poly1305` (2): ChaCha20-Poly1305, keyed by K_chacha, which every implementation
 *   derives from the DEK in the same way, so a value from a pipeline decrypts on a host.
 */
export const AeadAlgorithm = {
  Aes256Gcm: 1,
  ChaCha20Poly1305: 2,
} as const;
export type AeadAlgorithm = (typeof AeadAlgorithm)[keyof typeof AeadAlgorithm];

/** The name of each {@link AeadAlgorithm}, as options, telemetry and messages spell it. */
export type AeadAlgorithmName = keyof typeof AeadAlgorithm;

/** True if `value` is one of the {@link AeadAlgorithm} numbers. */
export function isAeadAlgorithm(value: unknown): value is AeadAlgorithm {
  return value === AeadAlgorithm.Aes256Gcm || value === AeadAlgorithm.ChaCha20Poly1305;
}

/** The name of `algorithm` ("Aes256Gcm", "ChaCha20Poly1305"). @throws InvalidArgumentError it isn't an AeadAlgorithm. */
export function aeadAlgorithmName(algorithm: AeadAlgorithm): AeadAlgorithmName {
  switch (algorithm) {
    case AeadAlgorithm.Aes256Gcm: return 'Aes256Gcm';
    case AeadAlgorithm.ChaCha20Poly1305: return 'ChaCha20Poly1305';
    default: throw new InvalidArgumentError(`${String(algorithm)} is not an AeadAlgorithm: use AeadAlgorithm.Aes256Gcm or AeadAlgorithm.ChaCha20Poly1305.`, 'ERR_HKDFGUARD_INVALID_ALGORITHM');
  }
}

/**
 * The algorithm named `name`, ignoring case as .NET's configuration binder does ("aes256gcm" is
 * Aes256Gcm), or undefined for any other name.
 */
export function parseAeadAlgorithm(name: string): AeadAlgorithm | undefined {
  const lower = name.trim().toLowerCase();
  if (lower === 'aes256gcm') return AeadAlgorithm.Aes256Gcm;
  if (lower === 'chacha20poly1305') return AeadAlgorithm.ChaCha20Poly1305;
  return undefined;
}

/**
 * Where a key ring keeps its ephemeral keys.
 *
 * - `Managed` (the default, and the only kind without a native library): a random DEK in this
 *   process's memory. It is protected only by that memory: anything that can read it can read the DEK.
 * - `Native`: a DEK the native library generates, wraps and keeps in its protected memory; the ring
 *   holds only the wrapped payload. Needs a service name and the native library.
 */
export const EphemeralKeyStorage = {
  Managed: 'Managed',
  Native: 'Native',
} as const;
export type EphemeralKeyStorage = (typeof EphemeralKeyStorage)[keyof typeof EphemeralKeyStorage];

/** True if `value` is one of the {@link EphemeralKeyStorage} values. */
export function isEphemeralKeyStorage(value: unknown): value is EphemeralKeyStorage {
  return value === EphemeralKeyStorage.Managed || value === EphemeralKeyStorage.Native;
}

/** The random nonce at the start of every sealed message, in bytes. */
export const AEAD_NONCE_SIZE = 12;
/** The authentication tag at the end of every sealed message, in bytes. */
export const AEAD_TAG_SIZE = 16;
/** How many bytes longer a sealed message (nonce ‖ ciphertext ‖ tag) is than its plaintext, for both algorithms. */
export const AEAD_OVERHEAD = AEAD_NONCE_SIZE + AEAD_TAG_SIZE;

/**
 * The length of a value - the canonical, padded standard base64 of nonce ‖ ciphertext ‖ tag, as
 * ASCII bytes with no NUL - for a plaintext of `plaintextLength` bytes: 4 × ⌈(n + 28) / 3⌉. It is
 * exactly the text after `enc::v<n>::` in a stored value, for both algorithms.
 */
export function aeadValueLength(plaintextLength: number): number {
  return 4 * Math.floor((plaintextLength + AEAD_OVERHEAD + 2) / 3);
}

/** An upper bound on the plaintext in a value of `valueLength` bytes: max(0, ⌊m / 4⌋ × 3 − 28). */
export function aeadMaxPlaintextLength(valueLength: number): number {
  return Math.max(0, Math.floor(valueLength / 4) * 3 - AEAD_OVERHEAD);
}

/** The prefix every configuration purpose starts with. */
export const CONFIGURATION_PURPOSE_PREFIX = 'HkdfGuard.EncryptedConfiguration';

/** The prefix of every protected-cache entry's AAD; key rings refuse protector names starting with it. */
export const CACHE_AAD_PREFIX = 'HkdfGuard.Cache:';

/** Longest service name, in characters. */
export const MAX_SERVICE_NAME_LENGTH = 128;

const encoder = new TextEncoder();

/** True if `s` holds no unpaired surrogate - valid UTF-16, so it has exactly one UTF-8 encoding. */
export function isWellFormed(s: string): boolean {
  return s.isWellFormed();
}

/** `s` with the ASCII letters a-z upper-cased and every other code unit left as it is. */
function upperAscii(s: string): string {
  return s.replace(/[a-z]+/g, (letters) => letters.toUpperCase());
}

/**
 * The purpose binding an encrypted configuration value to the configuration key it's stored under -
 * the single rule whoever writes a value (a pipeline) and whoever reads it must both derive, so a
 * value copied to a different key fails authentication. Every port implements it identically:
 * {@link CONFIGURATION_PURPOSE_PREFIX} + ":" + key, with the ASCII letters a-z upper-cased and every
 * other character left exactly as it is. Keys differing only in ASCII case share a purpose;
 * "café" and "CAFÉ" never do.
 *
 * @throws InvalidConfigurationKeyError the key is empty or holds an unpaired surrogate.
 */
export function configurationPurpose(configurationKey: string): string {
  if (configurationKey.length === 0) {
    throw new InvalidConfigurationKeyError('The configuration key must not be empty.');
  }
  if (!isWellFormed(configurationKey)) {
    throw new InvalidConfigurationKeyError('The configuration key is not valid UTF-16 (it holds an unpaired surrogate).');
  }
  return `${CONFIGURATION_PURPOSE_PREFIX}:${upperAscii(configurationKey)}`;
}

/** {@link configurationPurpose} as UTF-8 bytes - the AAD a configuration value is encrypted with. */
export function configurationAad(configurationKey: string): Uint8Array {
  return encoder.encode(configurationPurpose(configurationKey));
}

/**
 * The AAD a protected-cache entry stored under `name` is bound to: the UTF-8 bytes of
 * {@link CACHE_AAD_PREFIX} + name, with the ASCII letters a-z upper-cased - the same rule, and the
 * same matching, every port uses.
 *
 * @throws InvalidCacheNameError the name holds an unpaired surrogate.
 */
export function cacheAad(name: string): Uint8Array {
  if (!isWellFormed(name)) {
    throw new InvalidCacheNameError('The cache name is not valid UTF-16 (it holds an unpaired surrogate).');
  }
  return encoder.encode(CACHE_AAD_PREFIX + upperAscii(name));
}

/** The key a protected cache stores `name` under: matches exactly the names that share its AAD. */
export function cacheMatchKey(name: string): string {
  return upperAscii(name);
}

/**
 * Why `name` is not a valid service name - the identity of a KEK in the native KMS library: 1 to
 * {@link MAX_SERVICE_NAME_LENGTH} characters, each an ASCII letter, digit or '.', not starting with
 * '.' and never containing "..". Returns undefined for a valid name. The messages match every
 * other port's.
 */
export function serviceNameProblem(name: string | undefined | null): string | undefined {
  if (name === undefined || name === null || name.length === 0) {
    return 'A service name is required.';
  }
  if (name.length > MAX_SERVICE_NAME_LENGTH) {
    return `A service name is at most ${MAX_SERVICE_NAME_LENGTH} characters; this one is ${name.length}.`;
  }
  if (name[0] === '.') {
    return "A service name can't start with '.'.";
  }
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c === 0x2e) {
      if (name.charCodeAt(i - 1) === 0x2e) {
        return "A service name can't contain '..'.";
      }
    } else if (!(c >= 0x30 && c <= 0x39) && !(c >= 0x41 && c <= 0x5a) && !(c >= 0x61 && c <= 0x7a)) {
      return `A service name may contain only ASCII letters, digits and '.'; it has U+${c.toString(16).toUpperCase().padStart(4, '0')} at position ${i}.`;
    }
  }
  return undefined;
}

/** True if `name` satisfies every service-name rule. */
export function isValidServiceName(name: string | undefined | null): boolean {
  return serviceNameProblem(name) === undefined;
}

/**
 * Checks `name` against the service-name rules - before any native call, so a bad name fails with a
 * clear message and never crosses the boundary.
 *
 * @throws InvalidServiceNameError naming the rule broken.
 */
export function validateServiceName(name: string | undefined | null): asserts name is string {
  const problem = serviceNameProblem(name);
  if (problem !== undefined) {
    throw new InvalidServiceNameError(problem);
  }
}

/**
 * Zeroes every byte of `buffer`. Node has no pinned memory: zeroing is best-effort, reaching the
 * buffer's own bytes but not copies V8 or OpenSSL may have made. Keep secrets in buffers you
 * allocated with `Buffer.alloc` or `new Uint8Array` (never `Buffer.allocUnsafe`, which shares a
 * pool, and never a string, which can't be zeroed) and wipe them as soon as they are done with.
 */
export function wipe(buffer: Uint8Array | undefined): void {
  buffer?.fill(0);
}

/**
 * Why `JSON.parse` failed, as a location only - never V8's own message, which can quote the
 * document around the error, and a configuration document holds secrets. "at position 51" or "at
 * line 2 column 7" when V8 gave a location, otherwise "".
 */
export function jsonErrorLocation(error: unknown): string {
  const message = error instanceof Error ? error.message : '';
  const lineColumn = /line (\d+) column (\d+)/.exec(message);
  if (lineColumn !== null) return ` at line ${lineColumn[1]} column ${lineColumn[2]}`;
  const position = /position (\d+)/.exec(message);
  return position === null ? '' : ` at position ${position[1]}`;
}

/** What kind of JSON value `value` is - "a string", "an array" - for messages that must not repeat the value itself. */
export function jsonKind(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'an array';
  switch (typeof value) {
    case 'string': return 'a string';
    case 'number': return Number.isInteger(value) ? 'an integer' : 'a number with a fraction';
    case 'boolean': return 'a boolean';
    case 'object': return 'an object';
    default: return typeof value;
  }
}

/** True if `buffer` is empty or every byte is zero, in time that depends only on its length. */
export function isZero(buffer: Uint8Array): boolean {
  let accumulator = 0;
  for (const byte of buffer) {
    accumulator |= byte;
  }
  return accumulator === 0;
}
