/**
 * The managed crypto provider for HkdfGuard - the Node port of the .NET
 * HkdfGuard.CryptoProvider.Managed library: AES-256-GCM and ChaCha20-Poly1305 in this process,
 * through Node's OpenSSL, with no native library.
 *
 * - ManagedCryptoProviderFactory mints managed ephemeral keys (InMemoryCryptoProvider), on any
 *   platform; it refuses key files and native ephemeral keys, which need @runsecure/hkdfguard-native.
 * - AesGcmPipelineDataProtector encrypts secrets in a deployment pipeline before a key file exists.
 *
 * Every value is the value form - the canonical base64 of [12-byte random nonce | ciphertext |
 * 16-byte tag] - byte-compatible with the native library and the other ports.
 */
export { InMemoryCryptoProvider, ManagedCryptoProviderFactory } from './provider.js';
export { AesGcmPipelineDataProtector } from './pipeline.js';
export {
  ENCRYPTION_WARNING_THRESHOLD, isAlgorithmSupported, KEY_SIZE, MAX_ENCRYPTIONS_PER_KEY, NONCE_SIZE, OVERHEAD, TAG_SIZE,
} from './session.js';
