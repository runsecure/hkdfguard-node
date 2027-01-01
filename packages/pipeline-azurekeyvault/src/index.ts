/**
 * A secret pipeline writer over the secrets in one Azure Key Vault - the Node port of the .NET
 * HkdfGuard.Pipeline.AzureKeyVault library: pulls a fixed list of secrets with Get Secret (the
 * identity needs only `get` on secrets, never `list`), through a SecretClient
 * (@azure/keyvault-secrets) of its own whose pipeline policy takes each value out of the response
 * body before the SDK can turn it into a string; encrypts every value at once with a
 * PipelineDataProtector bound to its file name; and writes one file per secret - the folder layout
 * FilePerSecretCache reads. A secret holding a JSON object is read by key too ("Db-Login#password").
 * No key ring is involved.
 *
 * ```ts
 * import { DefaultAzureCredential } from '@azure/identity';
 * import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
 * import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
 * import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
 * import { AzureKeyVaultSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-azurekeyvault';
 *
 * // A new DEK for this run, at key version 3, used with ChaCha20-Poly1305 (AES-256-GCM when omitted).
 * const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.ChaCha20Poly1305);
 * const writer = new AzureKeyVaultSecretPipelineWriter('https://myvault.vault.azure.net/', new DefaultAzureCredential(), protector,
 *   ['Db-Login#username', 'Db-Login#password', 'Api-Key']);
 * try {
 *   await writer.pullSecrets();
 *   await writer.writeProtectedSecretFiles('/etc/hkdfguard/secrets/myapp');
 *   // Then deliver the DEK with protector.writeDek (hkdfguard wrap or seal-dek --dek-stdin), and emit the
 *   // host's KeyFiles entry: { Version: 3, Path: <key file>, Algorithm: "ChaCha20Poly1305" }.
 * } finally {
 *   await writer.close();
 * }
 * ```
 */
export { AzureKeyVaultSecretPipelineWriter, type AzureKeyVaultSecretPipelineWriterOptions, type KeyVaultCredential } from './writer.js';
export { InvalidSecretDataError, SecretsNotFoundError } from '@runsecure/hkdfguard-pipeline';
