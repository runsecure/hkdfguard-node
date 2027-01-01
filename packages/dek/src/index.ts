/**
 * The data-encryption-key layer every HkdfGuard store sits on - the Node port of the .NET
 * HkdfGuard.DataEncryptionKey library: DataEncryptionKey (one DEK over a crypto provider), KeyRing
 * (keys by version, with scheduled and early ephemeral-key rotation), its data protectors,
 * DefaultFormatProvider (the enc::v<version>::<base64> wire format), and buildKeyRing.
 *
 * It depends only on the abstractions: the crypto provider factory - managed
 * (@runsecure/hkdfguard-cryptoprovider-managed) or native (@runsecure/hkdfguard-native) - is supplied
 * by the caller.
 */
export { DataEncryptionKey } from './key.js';
export { DEFAULT_MAX_ENCRYPTED_LENGTH, DefaultFormatProvider, InvalidFormatError } from './format.js';
export { DuplicateVersionError, KeyRing, type EphemeralKeyCreator } from './keyring.js';
export {
  buildKeyRing, DEFAULT_EPHEMERAL_KEY_RETENTION_HOURS, DEFAULT_EPHEMERAL_KEY_ROTATION_HOURS, MAX_EPHEMERAL_KEY_ROTATION_HOURS,
  MIN_EPHEMERAL_KEY_RETENTION_MINUTES, MIN_EPHEMERAL_KEY_ROTATION_HOURS, type EphemeralKeyConfig, type KeyFileConfig, type KeyRingConfig,
} from './build.js';
export {
  InvalidOptionsError, keyRingConfigFromOptions, keyRingOptionsFromJson, MAX_EPHEMERAL_KEY_RETENTION_HOURS, validateKeyRingOptions,
  type KeyFileOptions, type KeyRingOptions,
} from './options.js';
