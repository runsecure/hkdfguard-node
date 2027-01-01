import { resolve as resolvePath } from 'node:path';
import {
  AeadAlgorithm, InvalidArgumentError, isAeadAlgorithm, isEphemeralKeyStorage, validateServiceName,
  type CryptoProvider, type CryptoProviderFactory, type EncryptedFormatProvider,
  type EphemeralKeyStorage,
} from '@runsecure/hkdfguard-abstractions';
import { optionalSwitch, ownOptions } from '@runsecure/hkdfguard-abstractions/internal';
import type { Logger } from '@runsecure/hkdfguard-diagnostics';
import { DataEncryptionKey } from './key.js';
import { KeyRing, MAX_TIMER_DELAY_MS, Rotation, setRotation } from './keyring.js';

const HOUR_MS = 60 * 60 * 1000;

/** How often a ring with ephemeral keys rotates them, unless configured otherwise. */
export const DEFAULT_EPHEMERAL_KEY_ROTATION_HOURS = 24;
/** The shortest rotation accepted - rotating faster loads the KEK for no security. */
export const MIN_EPHEMERAL_KEY_ROTATION_HOURS = 1;
/**
 * The longest rotation accepted: 596 hours, the most whole hours a Node.js timer can wait. A delay
 * over 2^31-1 ms (about 596.5 hours) is not an error in Node - it is silently clamped to 1 ms, which
 * would rotate keys back to back without end. The .NET port accepts up to 1193; a shared
 * configuration above 596 is refused here rather than misbehaving.
 */
export const MAX_EPHEMERAL_KEY_ROTATION_HOURS = Math.floor(MAX_TIMER_DELAY_MS / HOUR_MS);
/** How long a superseded ephemeral key stays registered, unless configured otherwise. */
export const DEFAULT_EPHEMERAL_KEY_RETENTION_HOURS = 24;
/** The shortest retention accepted, in minutes. */
export const MIN_EPHEMERAL_KEY_RETENTION_MINUTES = 1;
/** A key file: its path, and the algorithm its key is used with when not the ring's. */
export interface KeyFileConfig {
  path: string;
  algorithm?: AeadAlgorithm;
}

/** An ephemeral version, and the algorithm its key is used with when not the ring's. */
export interface EphemeralKeyConfig {
  version: number;
  algorithm?: AeadAlgorithm;
}

/**
 * What {@link buildKeyRing} assembles. The crypto provider factory opens each key file - only a
 * factory with the native library can, and this package never touches the file: its path is
 * resolved to a full path, and nothing else - and creates each ephemeral key, in managed memory or,
 * with ephemeralKeyStorage 'Native', in the native library.
 *
 * Every key has one algorithm: the ring's (AES-256-GCM unless `algorithm` sets another), or its own.
 * Neither a key file nor a value records it, so it is configuration, and must stay the same for a
 * key file as long as values under it exist.
 *
 * Key files are rotated by deployment. Ephemeral keys are rotated by the ring: one with any
 * ephemeral key adds a fresh one as its current version every ephemeralKeyRotationHours, and early,
 * whenever the current one can no longer encrypt. A rotating ring must have its highest ephemeral
 * version above every key file, or the first rotation would replace a key file as current with a key
 * that doesn't survive a restart; buildKeyRing refuses it.
 */
export interface KeyRingConfig {
  /** Opens key files and creates ephemeral keys. */
  cryptoProviderFactory: CryptoProviderFactory;
  /** The algorithm of every key that doesn't name its own; AES-256-GCM when omitted. */
  algorithm?: AeadAlgorithm;
  /**
   * Versions whose DEK is in a key file, opened by the native library: a path, or a path with the
   * key's own algorithm. Relative paths are resolved against the working directory.
   */
  keyFiles?: Readonly<Record<number, string | KeyFileConfig>> | ReadonlyMap<number, string | KeyFileConfig>;
  /**
   * Versions whose DEK is generated at build time and never written to disk - a version, or a
   * version with the key's own algorithm. The highest version overall becomes current. Unless
   * rotation is disabled, the highest must be above every key file.
   */
  ephemeralKeys?: readonly (number | EphemeralKeyConfig)[];
  /**
   * Where ephemeral keys live: 'Managed' (the default) - a random DEK in this process's memory - or
   * 'Native' - a DEK the native library generates and wraps under the service's KEK, which never
   * enters this process. Applies to every ephemeral version, at build and at each rotation.
   */
  ephemeralKeyStorage?: EphemeralKeyStorage;
  /** Formats protected values; a DefaultFormatProvider when omitted. */
  formatProvider?: EncryptedFormatProvider;
  /** The KEK's service name: required with key files, and with native ephemeral keys; validated when set. */
  serviceName?: string;
  /** Hours between scheduled ephemeral-key rotations (1-596); 24 when omitted. A ring of key files never rotates. */
  ephemeralKeyRotationHours?: number;
  /**
   * Turns scheduled rotation off: the ephemeral key built at startup stays current until it can no
   * longer encrypt (an early rotation still replaces it then) or the process restarts. Required when
   * a key file's version is above every ephemeral version, so that key file stays current.
   */
  disableEphemeralKeyRotation?: boolean;
  /** Minutes (at least 1) a superseded ephemeral key stays registered for decryption; 24 hours when omitted. */
  ephemeralKeyRetentionMinutes?: number;
  /** Receives an entry for every rotation, failed rotation and retirement, and a warning as a managed key nears its encryption limit. */
  logger?: Logger;
  /** Cancels opening key files and creating native ephemeral keys; anything already created is closed. */
  signal?: AbortSignal;
}

/** Test hooks, reached only through {@link buildKeyRingForTests}. */
export interface BuildInternals {
  manualRotation?: boolean;
  /** The least time between two early rotations' starts; a minute unless set. */
  earlyRotationMinimumGapMs?: number;
}

function invalid(message: string): InvalidArgumentError {
  return new InvalidArgumentError(message, 'ERR_HKDFGUARD_INVALID_CONFIG');
}

const CONFIG_FIELDS: (keyof KeyRingConfig)[] = [
  'cryptoProviderFactory', 'algorithm', 'keyFiles', 'ephemeralKeys', 'ephemeralKeyStorage', 'formatProvider', 'serviceName',
  'ephemeralKeyRotationHours', 'disableEphemeralKeyRotation', 'ephemeralKeyRetentionMinutes', 'logger', 'signal',
];

function checkAlgorithm(algorithm: unknown, what: string): void {
  if (algorithm !== undefined && !isAeadAlgorithm(algorithm)) {
    throw new InvalidArgumentError(`${what} has algorithm ${String(algorithm)}, which is not an AeadAlgorithm.`, 'ERR_HKDFGUARD_INVALID_ALGORITHM');
  }
}

interface ResolvedKeyFile {
  version: number;
  fullPath: string;
  algorithm: AeadAlgorithm;
}

/** The key files in version order, each resolved to a full path, with its algorithm; the same file twice is refused. */
function resolveKeyFiles(config: KeyRingConfig, algorithm: AeadAlgorithm): ResolvedKeyFile[] {
  const keyFiles = config.keyFiles;
  if (keyFiles === undefined) return [];
  // An object's keys are strings: only one spelling a whole number is a version - Number() would take
  // "", " 7 ", "0x10" and "1e2" as 0, 7, 16 and 100.
  const version = (key: string) => {
    if (!/^-?\d+$/.test(key)) throw invalid(`Key file version '${key.slice(0, 32)}' isn't a whole number.`);
    return Number(key);
  };
  const list = keyFiles instanceof Map ? [...keyFiles] : Object.entries(keyFiles).map(([v, p]) => [version(v), p] as const);
  // Version order, so a failure is reported for the same file every time.
  const sorted = [...list].sort(([a], [b]) => a - b);
  const versionsByPath = new Map<string, number>();
  return sorted.map(([version, entry]) => {
    const keyFile = typeof entry === 'string' || entry === undefined || entry === null ? entry
      : ownOptions(entry, ['path', 'algorithm'], `keyFiles[${version}]`, 'ERR_HKDFGUARD_INVALID_CONFIG');
    const path = typeof keyFile === 'string' ? keyFile : keyFile?.path;
    if (typeof path !== 'string' || path.trim() === '') throw invalid(`Key file version ${version} is missing a path.`);
    const own = typeof keyFile === 'string' ? undefined : keyFile!.algorithm;
    checkAlgorithm(own, `Key file version ${version}`);
    // path.resolve works on the string alone; nothing else is done with the path. One DEK under two
    // versions would be one key counted twice, so the same file at two versions is refused - by the
    // full path as given: a hard link, a copy or another case naming the same DEK can't be seen,
    // since only the native library looks at key files.
    const fullPath = resolvePath(path);
    const key = process.platform === 'win32' ? fullPath.toLowerCase() : fullPath;
    const other = versionsByPath.get(key);
    if (other !== undefined) {
      throw invalid(`Key file '${fullPath}' is registered at versions ${other} and ${version}; each key file holds one DEK and belongs at one version.`);
    }
    versionsByPath.set(key, version);
    return { version, fullPath, algorithm: own ?? algorithm };
  });
}

function ephemeralEntries(config: KeyRingConfig, algorithm: AeadAlgorithm): EphemeralKeyConfig[] {
  return (config.ephemeralKeys ?? []).map((given, i) => {
    const entry = typeof given === 'number' || given === undefined || given === null ? given
      : ownOptions(given, ['version', 'algorithm'], `ephemeralKeys[${i}]`, 'ERR_HKDFGUARD_INVALID_CONFIG');
    const version = typeof entry === 'number' ? entry : entry?.version;
    const own = typeof entry === 'number' ? undefined : entry?.algorithm;
    checkAlgorithm(own, `Ephemeral version ${version}`);
    return { version, algorithm: own ?? algorithm };
  });
}

function validate(config: KeyRingConfig): { keyFiles: ResolvedKeyFile[]; ephemeral: EphemeralKeyConfig[]; algorithm: AeadAlgorithm; native: boolean; rotationDisabled: boolean } {
  if (!config.cryptoProviderFactory) throw invalid('A cryptoProviderFactory is required.');
  checkAlgorithm(config.algorithm, 'The ring');
  const algorithm = config.algorithm ?? AeadAlgorithm.Aes256Gcm;
  if (config.ephemeralKeyStorage !== undefined && !isEphemeralKeyStorage(config.ephemeralKeyStorage)) {
    throw invalid(`ephemeralKeyStorage must be 'Managed' or 'Native', got '${String(config.ephemeralKeyStorage)}'.`);
  }
  const native = config.ephemeralKeyStorage === 'Native';
  const keyFiles = resolveKeyFiles(config, algorithm);
  const ephemeral = ephemeralEntries(config, algorithm);
  if (keyFiles.length === 0 && ephemeral.length === 0) throw invalid('At least one key file or ephemeral key is required.');
  if (config.serviceName !== undefined) validateServiceName(config.serviceName);
  if (keyFiles.length > 0 && config.serviceName === undefined) throw invalid('A serviceName is required with key files.');
  if (native && ephemeral.length > 0 && config.serviceName === undefined) throw invalid("A serviceName is required with ephemeralKeyStorage 'Native'.");
  const hours = config.ephemeralKeyRotationHours;
  if (hours !== undefined && !(Number.isInteger(hours) && hours >= MIN_EPHEMERAL_KEY_ROTATION_HOURS && hours <= MAX_EPHEMERAL_KEY_ROTATION_HOURS)) {
    throw invalid(`ephemeralKeyRotationHours must be between ${MIN_EPHEMERAL_KEY_ROTATION_HOURS} and ${MAX_EPHEMERAL_KEY_ROTATION_HOURS}.`);
  }
  const rotationDisabled = optionalSwitch(config.disableEphemeralKeyRotation, 'disableEphemeralKeyRotation', 'ERR_HKDFGUARD_INVALID_CONFIG');
  if (hours !== undefined && rotationDisabled) {
    throw invalid("disableEphemeralKeyRotation and ephemeralKeyRotationHours can't both be set: one turns rotation off, the other schedules it.");
  }
  const minutes = config.ephemeralKeyRetentionMinutes;
  if (minutes !== undefined && !(Number.isFinite(minutes) && minutes >= MIN_EPHEMERAL_KEY_RETENTION_MINUTES)) {
    throw invalid(`ephemeralKeyRetentionMinutes must be at least ${MIN_EPHEMERAL_KEY_RETENTION_MINUTES}.`);
  }
  const superseded = keyFileSupersededProblem(keyFiles.map((k) => k.version), ephemeral.map((e) => e.version), rotationDisabled, 'disableEphemeralKeyRotation');
  if (superseded !== undefined) throw invalid(superseded);
  return { keyFiles, ephemeral, algorithm, native, rotationDisabled };
}

/**
 * Why a rotating ring's first rotation would supersede a key file, or undefined when it can't: a
 * rotation adds its key at currentVersion + 1, so a key file above every ephemeral version would
 * stop being current. `disableSetting` names the setting that turns rotation off.
 * @internal Shared with validateKeyRingOptions.
 */
export function keyFileSupersededProblem(keyFileVersions: readonly number[], ephemeralVersions: readonly number[], rotationDisabled: boolean | undefined, disableSetting: string): string | undefined {
  if (ephemeralVersions.length === 0 || keyFileVersions.length === 0 || rotationDisabled) return undefined;
  const highestKeyFile = Math.max(...keyFileVersions);
  if (!(highestKeyFile > Math.max(...ephemeralVersions))) return undefined;
  return `Key file version ${highestKeyFile} is above every ephemeral version, so the first scheduled rotation would replace it as the current version and new values would be encrypted under a key that does not survive a restart. Configure the ephemeral key at a version above every key file, or set ${disableSetting}.`;
}

async function addOwned(ring: KeyRing, version: number, key: DataEncryptionKey): Promise<void> {
  try {
    ring.add(version, key);
  } catch (error) {
    await key.close();
    throw error;
  }
}

/**
 * Opens each key file, creates each ephemeral key, and returns the populated key ring. A ring with
 * ephemeral keys rotates them - on a schedule unless disableEphemeralKeyRotation is set, and early
 * whenever its current one can no longer encrypt. The whole config is checked before anything is
 * opened or created. If anything fails partway - a key file the native library refuses, a version
 * registered twice, the signal aborted - every key created so far is closed and the error rethrown.
 */
export function buildKeyRing(config: KeyRingConfig): Promise<KeyRing> {
  return build(config, {});
}

/**
 * Tests only: {@link buildKeyRing} with test hooks, such as rotation the test drives itself.
 * Exported from this module for the package's own tests, never from the package index - the
 * exports map keeps it out of reach.
 */
export function buildKeyRingForTests(config: KeyRingConfig, internals: BuildInternals): Promise<KeyRing> {
  return build(config, internals);
}

async function build(given: KeyRingConfig, internals: BuildInternals): Promise<KeyRing> {
  // Only the config's own members, and none it doesn't know (security review L34, H16).
  const config = ownOptions(given, CONFIG_FIELDS, 'KeyRingConfig', 'ERR_HKDFGUARD_INVALID_CONFIG');
  const { keyFiles, ephemeral, native, rotationDisabled } = validate(config);
  const { cryptoProviderFactory: factory, signal, serviceName } = config;
  // A build cancelled before it starts creates nothing - even a ring of managed ephemeral keys alone.
  signal?.throwIfAborted();
  const ring = new KeyRing(config.formatProvider);

  // Every ephemeral key, at build and at each rotation, is made here.
  const createEphemeralKey = async (algorithm: AeadAlgorithm, keySignal?: AbortSignal): Promise<DataEncryptionKey> => {
    const provider: CryptoProvider = native
      ? await factory.createNativeEphemeral(serviceName!, algorithm, keySignal)
      : factory.createEphemeral(algorithm);
    return new DataEncryptionKey(provider);
  };

  try {
    for (const { version, fullPath, algorithm } of keyFiles) {
      signal?.throwIfAborted();
      await addOwned(ring, version, new DataEncryptionKey(await factory.openKeyFile(serviceName!, fullPath, algorithm, signal)));
    }
    if (ephemeral.length === 0) return ring;

    const rotation = new Rotation(ring,
      rotationDisabled ? undefined : (config.ephemeralKeyRotationHours ?? DEFAULT_EPHEMERAL_KEY_ROTATION_HOURS) * HOUR_MS,
      (config.ephemeralKeyRetentionMinutes ?? DEFAULT_EPHEMERAL_KEY_RETENTION_HOURS * 60) * 60 * 1000,
      ephemeral.map((e) => e.version),
      (algorithm, rotationSignal) => createEphemeralKey(algorithm, rotationSignal),
      config.logger,
      internals.manualRotation);
    setRotation(ring, rotation);
    if (internals.earlyRotationMinimumGapMs !== undefined) rotation.earlyRotationMinimumGapMs = internals.earlyRotationMinimumGapMs;
    for (const { version, algorithm } of ephemeral) {
      signal?.throwIfAborted();
      const key = await createEphemeralKey(algorithm!, signal);
      await addOwned(ring, version, key);
      rotation.trackEphemeralKey(version, key);
    }
    return ring;
  } catch (error) {
    await ring.close().catch(() => undefined);
    throw error;
  }
}
