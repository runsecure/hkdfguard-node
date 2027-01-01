import {
  HkdfGuardError, InvalidArgumentError, isAeadAlgorithm, isEphemeralKeyStorage, jsonErrorLocation, jsonKind, parseAeadAlgorithm, serviceNameProblem,
  type AeadAlgorithm, type CryptoProviderFactory, type EphemeralKeyStorage,
} from '@runsecure/hkdfguard-abstractions';
import { configurationMember, configurationMembers, duplicateJsonMember, ownOptions } from '@runsecure/hkdfguard-abstractions/internal';
import { keyFileSupersededProblem, MAX_EPHEMERAL_KEY_ROTATION_HOURS, type KeyRingConfig } from './build.js';

/** The longest EphemeralKeyRetentionHours accepted: ten years, as in every port. */
export const MAX_EPHEMERAL_KEY_RETENTION_HOURS = 87_600;

/** Options that break one or more rules; the message lists every rule broken. */
export class InvalidOptionsError extends HkdfGuardError {
  constructor(readonly failures: readonly string[]) {
    super('ERR_HKDFGUARD_INVALID_OPTIONS', `Invalid HkdfGuard options:\n  ${failures.join('\n  ')}`);
  }
}

/** One key file: a version paired with the path of its wrapped DEK, and the key's algorithm when not the ring's. */
export interface KeyFileOptions {
  Version: number;
  Path: string;
  Algorithm?: AeadAlgorithm;
}

/**
 * The file-loadable form of {@link KeyRingConfig}: plain data with the field names and units of the
 * .NET port's HkdfGuardOptions, so one "HkdfGuard" section of an appsettings.json configures every
 * port. It carries no behavior - the crypto provider factory a ring needs is given to
 * {@link keyRingConfigFromOptions}.
 */
export interface KeyRingOptions {
  /** Identifies this ring's KEK to the native library. Required with key files, and with native ephemeral keys. */
  ServiceName?: string;
  /** The ring's default algorithm, used by every key without one of its own; AES-256-GCM when unset. */
  Algorithm?: AeadAlgorithm;
  /** Where ephemeral keys live: 'Managed' (unset) or 'Native', which needs ServiceName and a KEK for it on the host. */
  EphemeralKeyStorage?: EphemeralKeyStorage;
  /** Hours (1-596) between scheduled ephemeral key rotations. Can't be combined with DisableEphemeralKeyRotation. */
  EphemeralKeyRotationHours?: number;
  /** Turns scheduled rotation off (early rotation still happens). Required when a KeyFiles version is above every EphemeralKeys version. */
  DisableEphemeralKeyRotation?: boolean;
  /** Hours (1-87,600) a superseded ephemeral key stays registered for decryption. */
  EphemeralKeyRetentionHours?: number;
  /** Versions whose DEK is in a key file, opened by the native library. */
  KeyFiles?: KeyFileOptions[];
  /** Versions whose DEK is generated at startup and never written to disk. */
  EphemeralKeys?: number[];
}

const FIELDS: (keyof KeyRingOptions)[] = [
  'ServiceName', 'Algorithm', 'EphemeralKeyStorage', 'EphemeralKeyRotationHours', 'DisableEphemeralKeyRotation',
  'EphemeralKeyRetentionHours', 'KeyFiles', 'EphemeralKeys',
];
const KEY_FILE_FIELDS: (keyof KeyFileOptions)[] = ['Version', 'Path', 'Algorithm'];
const ALGORITHMS = 'Aes256Gcm or ChaCha20Poly1305';

/**
 * Every rule {@link keyRingConfigFromOptions} enforces, as the .NET port's validator words them - a
 * valid ServiceName, and one wherever a KEK is needed, every range, known algorithms and storage, no
 * contradictory settings, at least one key, a path for every key file, no version registered twice,
 * and, unless rotation is disabled, no key file above every ephemeral version. Empty when the
 * options are valid.
 */
export function validateKeyRingOptions(given: KeyRingOptions): string[] {
  // Only the options' own members, and none it doesn't know (security review L34, H16).
  let options: KeyRingOptions;
  let keyFiles: KeyFileOptions[];
  try {
    options = ownOptions(given, FIELDS, 'KeyRingOptions');
    keyFiles = (options.KeyFiles ?? []).map((keyFile, i) => ownOptions(keyFile, KEY_FILE_FIELDS, `KeyRingOptions.KeyFiles[${i}]`));
  } catch (error) {
    return [(error as Error).message];
  }
  const failures: string[] = [];
  const serviceName = options.ServiceName?.trim() === '' ? undefined : options.ServiceName;
  // Validated when set; required only where a KEK is used (below).
  const problem = serviceName === undefined ? undefined : serviceNameProblem(serviceName);
  if (problem !== undefined) failures.push(`ServiceName is invalid: ${problem}`);

  const outside = (value: number | undefined, min: number, max = Infinity) => value !== undefined && !(Number.isInteger(value) && value >= min && value <= max);
  if (outside(options.EphemeralKeyRotationHours, 1, MAX_EPHEMERAL_KEY_ROTATION_HOURS)) failures.push(`EphemeralKeyRotationHours must be between 1 and ${MAX_EPHEMERAL_KEY_ROTATION_HOURS}.`);
  if (outside(options.EphemeralKeyRetentionHours, 1, MAX_EPHEMERAL_KEY_RETENTION_HOURS)) failures.push(`EphemeralKeyRetentionHours must be between 1 and ${MAX_EPHEMERAL_KEY_RETENTION_HOURS}.`);
  if (options.DisableEphemeralKeyRotation !== undefined && typeof options.DisableEphemeralKeyRotation !== 'boolean') {
    failures.push('DisableEphemeralKeyRotation must be true or false.');
  }
  if (options.DisableEphemeralKeyRotation === true && options.EphemeralKeyRotationHours !== undefined) {
    failures.push("DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set: one turns rotation off, the other schedules it.");
  }

  const ephemeral = options.EphemeralKeys ?? [];
  if (keyFiles.length === 0 && ephemeral.length === 0) failures.push('At least one key file or ephemeral key is required.');
  if (keyFiles.length > 0 && serviceName === undefined) failures.push('ServiceName is required with key files: it names the KEK they are wrapped under.');
  if (options.Algorithm !== undefined && !isAeadAlgorithm(options.Algorithm)) failures.push(`Algorithm must be ${ALGORITHMS}.`);
  if (options.EphemeralKeyStorage !== undefined && !isEphemeralKeyStorage(options.EphemeralKeyStorage)) failures.push('EphemeralKeyStorage must be Managed or Native.');
  if (options.EphemeralKeyStorage === 'Native' && ephemeral.length > 0 && serviceName === undefined) {
    failures.push('ServiceName is required with native ephemeral keys: it names the KEK they are wrapped under.');
  }
  for (const keyFile of keyFiles) {
    if ((keyFile.Path ?? '').trim() === '') failures.push(`KeyFiles version ${keyFile.Version} is missing a path.`);
    if (keyFile.Algorithm !== undefined && !isAeadAlgorithm(keyFile.Algorithm)) {
      failures.push(`KeyFiles version ${keyFile.Version} has an unknown algorithm; it must be ${ALGORITHMS}.`);
    }
  }
  const seen = new Map<number, number>();
  for (const version of [...keyFiles.map((k) => k.Version), ...ephemeral]) {
    seen.set(version, (seen.get(version) ?? 0) + 1);
    if (seen.get(version) === 2) failures.push(`Version ${version} is registered more than once across KeyFiles/EphemeralKeys.`);
  }
  const superseded = keyFileSupersededProblem(keyFiles.map((k) => k.Version), ephemeral, options.DisableEphemeralKeyRotation === true, 'DisableEphemeralKeyRotation');
  if (superseded !== undefined) failures.push(superseded);
  return failures;
}

/**
 * Validates `options` and returns the {@link KeyRingConfig} they describe, with the behavior options
 * can't carry as data. Settings left unset keep buildKeyRing's defaults; further fields
 * (formatProvider, logger, signal) can be set on the result.
 *
 * @throws InvalidOptionsError listing every rule broken.
 */
export function keyRingConfigFromOptions(given: KeyRingOptions, cryptoProviderFactory: CryptoProviderFactory): KeyRingConfig {
  const failures = validateKeyRingOptions(given);
  if (failures.length > 0) throw new InvalidOptionsError(failures);
  // The copies validateKeyRingOptions judged: own members only.
  const options = ownOptions(given, FIELDS, 'KeyRingOptions');
  const keyFiles = (options.KeyFiles ?? []).map((keyFile, i) => ownOptions(keyFile, KEY_FILE_FIELDS, `KeyRingOptions.KeyFiles[${i}]`));

  const serviceName = options.ServiceName?.trim() === '' ? undefined : options.ServiceName;
  const config: KeyRingConfig = {
    cryptoProviderFactory,
    keyFiles: new Map(keyFiles.map((k) => [k.Version, { path: k.Path, algorithm: k.Algorithm }])),
    ephemeralKeys: [...(options.EphemeralKeys ?? [])],
  };
  if (serviceName !== undefined) config.serviceName = serviceName;
  if (options.Algorithm !== undefined) config.algorithm = options.Algorithm;
  if (options.EphemeralKeyStorage !== undefined) config.ephemeralKeyStorage = options.EphemeralKeyStorage;
  if (options.DisableEphemeralKeyRotation === true) config.disableEphemeralKeyRotation = true;
  if (options.EphemeralKeyRotationHours !== undefined) config.ephemeralKeyRotationHours = options.EphemeralKeyRotationHours;
  if (options.EphemeralKeyRetentionHours !== undefined) config.ephemeralKeyRetentionMinutes = options.EphemeralKeyRetentionHours * 60;
  return config;
}

/**
 * Reads {@link KeyRingOptions} from `section` of a JSON document - the "HkdfGuard" section of an
 * appsettings.json, or a nested path such as "Security:HkdfGuard"; "" reads the whole document. As
 * .NET's configuration does, section and field names match ignoring ASCII case (only: a look-alike
 * letter such as the Kelvin sign is a different name), and numbers and booleans may be given as
 * strings ("60", "true") - which is how environment-variable overrides arrive. An integer is digits
 * only, as .NET parses one: not 1e3, 1.0 or " 60". The result is not validated;
 * keyRingConfigFromOptions does that.
 *
 * Unlike .NET's binder, an unknown field is an error, never ignored: it is most likely a typo that
 * would leave a safe default in place of what was meant ("EphemeralKeysStorage").
 *
 * @throws InvalidArgumentError bad JSON, a member named twice in one object (anywhere in the
 * document, as .NET's configuration refuses it), two members of the section, or of a key file, whose
 * names differ only in case, an unknown field, a missing section, or a value of the wrong type.
 * Messages name the field and the kind of value found, never the value or any of the document.
 */
export function keyRingOptionsFromJson(document: string, section = 'HkdfGuard'): KeyRingOptions {
  const fail = (message: string) => new InvalidArgumentError(message, 'ERR_HKDFGUARD_INVALID_OPTIONS_JSON');
  let node: unknown;
  try {
    // A number written other than in digits alone (1e3, 1.0) is kept apart, for integer() to refuse
    // as .NET does: JSON.parse would make it 1000 or 1.
    node = JSON.parse(document, (_key, value: unknown, context?: { source?: string }) =>
      (typeof value === 'number' && context?.source !== undefined && !/^-?\d+$/.test(context.source) ? new WrittenNumber() : value));
  } catch (error) {
    throw fail(`Reading options section '${section}': invalid JSON${jsonErrorLocation(error)}.`);
  }
  // JSON.parse keeps the last of two members of one name. Option names aren't secret, so it's named.
  const duplicate = duplicateJsonMember(document);
  if (duplicate !== undefined) throw fail(`Reading options section '${section}': the JSON document names '${duplicate}' more than once in one object.`);
  let path = '';
  for (const name of section === '' ? [] : section.split(':')) {
    const child = isObject(node) ? configurationMember(node, name, path === '' ? 'the JSON document' : path, fail) : undefined;
    if (child === undefined) throw fail(`The JSON document has no '${section}' section.`);
    node = child;
    path = path === '' ? name : `${path}:${name}`;
  }
  if (!isObject(node)) throw fail(`The '${section}' section is not an object.`);

  const at = (field: string) => `${section === '' ? '' : `${section}:`}${field}`;
  const kind = (value: unknown) => (value instanceof WrittenNumber ? 'a number with an exponent or a decimal point' : jsonKind(value));
  const integer = (value: unknown, field: string): number => {
    const n = typeof value === 'string' && /^-?\d+$/.test(value) ? Number(value) : value;
    if (typeof n !== 'number' || !Number.isInteger(n)) throw fail(`'${at(field)}' must be an integer, written in digits only, got ${kind(value)}.`);
    return n;
  };
  const boolean = (value: unknown, field: string): boolean => {
    if (typeof value === 'boolean') return value;
    if (typeof value === 'string' && /^(true|false)$/i.test(value.trim())) return value.trim().toLowerCase() === 'true';
    throw fail(`'${at(field)}' must be true or false, got ${kind(value)}.`);
  };
  // As .NET's binder reads an enum: its name, ignoring case, or its number.
  const algorithm = (value: unknown, field: string): AeadAlgorithm => {
    const parsed = typeof value === 'string'
      ? (/^\s*\d+\s*$/.test(value) ? Number(value) : parseAeadAlgorithm(value))
      : value;
    if (!isAeadAlgorithm(parsed)) throw fail(`'${at(field)}' must be ${ALGORITHMS}, got ${kind(value)}.`);
    return parsed;
  };
  const storage = (value: unknown, field: string): EphemeralKeyStorage => {
    const lower = typeof value === 'string' ? value.trim().toLowerCase() : undefined;
    if (lower === 'managed' || lower === '0') return 'Managed';
    if (lower === 'native' || lower === '1') return 'Native';
    throw fail(`'${at(field)}' must be Managed or Native, got ${kind(value)}.`);
  };
  const array = (value: unknown, field: string): unknown[] => {
    if (Array.isArray(value)) return value;
    // .NET configuration has no arrays: they arrive as objects keyed "0", "1", ... - accept those too.
    if (isObject(value) && Object.keys(value).every((k) => /^\d+$/.test(k))) {
      return Object.entries(value).sort(([a], [b]) => Number(a) - Number(b)).map(([, v]) => v);
    }
    throw fail(`'${at(field)}' must be a list.`);
  };

  const options: KeyRingOptions = {};
  for (const [field, value] of configurationMembers(node, FIELDS, section === '' ? 'the JSON document' : section, fail) as Map<keyof KeyRingOptions, unknown>) {
    if (value === undefined || value === null) continue;
    switch (field) {
      case 'ServiceName':
        if (typeof value !== 'string') throw fail(`'${at(field)}' must be a string.`);
        options.ServiceName = value;
        break;
      case 'Algorithm':
        options.Algorithm = algorithm(value, field);
        break;
      case 'EphemeralKeyStorage':
        options.EphemeralKeyStorage = storage(value, field);
        break;
      case 'DisableEphemeralKeyRotation':
        options[field] = boolean(value, field);
        break;
      case 'KeyFiles':
        options.KeyFiles = array(value, field).map((entry, i) => {
          if (!isObject(entry)) throw fail(`'${at(`${field}:${i}`)}' must be an object with Version and Path.`);
          const members = configurationMembers(entry, KEY_FILE_FIELDS, at(`${field}:${i}`), fail);
          const path = members.get('Path');
          const keyFile: KeyFileOptions = { Version: integer(members.get('Version'), `${field}:${i}:Version`), Path: typeof path === 'string' ? path : '' };
          const own = members.get('Algorithm');
          if (own !== undefined && own !== null) keyFile.Algorithm = algorithm(own, `${field}:${i}:Algorithm`);
          return keyFile;
        });
        break;
      case 'EphemeralKeys':
        options.EphemeralKeys = array(value, field).map((v, i) => integer(v, `${field}:${i}`));
        break;
      default:
        options[field] = integer(value, field);
    }
  }
  return options;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof WrittenNumber);
}

/** A JSON number written with an exponent or a decimal point: never an integer here, as in .NET. */
class WrittenNumber {}
