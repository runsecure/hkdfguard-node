/**
 * The native crypto provider for HkdfGuard - the Node port of the .NET HkdfGuard.Native library:
 * key files and native ephemeral keys held in the native HkdfGuard library's protected memory,
 * under the service's KEK in a TPM, the Secure Enclave or the Platform Crypto Provider.
 *
 * - NativeCryptoProviderFactory opens key files and creates native ephemeral keys, each probed
 *   before it is returned, and mints managed ephemeral keys too. Pass it to buildKeyRing.
 * - NativeCryptoProvider is a key it returns: the DEK never enters this process's memory.
 * - NativeSecretSource reads passwords from protected-secret files (`hkdfguard protect`, Linux
 *   only): a ProtectedReadOnlyCache for the certificate loader's password source.
 * - NativeKeyError is a native refusal without an error class of its own (spec §11); the others
 *   are the shared ones from @runsecure/hkdfguard-abstractions, and KeyFileRefusedError from
 *   @runsecure/hkdfguard-native-interop.
 */
export { NativeCryptoProviderFactory } from './factory.js';
export { NativeCryptoProvider } from './provider.js';
export { NativeKeyError } from './errors.js';
export { isValidSecretName, NativeSecretSource, type ProtectedSecretFiles } from './secretsource.js';
