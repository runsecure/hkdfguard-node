/**
 * A secret pipeline writer over Google Cloud Secret Manager - the Node port of the .NET
 * HkdfGuard.Pipeline.GoogleSecretManager library: pulls a fixed list of secrets with
 * AccessSecretVersion (their latest versions), through a SecretManagerServiceClient
 * (@google-cloud/secret-manager) - the caller's, or one of its own from create() - taking each
 * payload out of the response before the client can make it a message; checks it against its CRC32C
 * and the secret it names; encrypts every value at once with a PipelineDataProtector bound to its
 * file name; and writes one file per secret - the folder layout FilePerSecretCache reads. A payload
 * holding a JSON object is read by key too ("db-login#password"). No key ring is involved.
 *
 * ```ts
 * import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
 * import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
 * import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
 * import { GoogleSecretManagerSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-googlesecretmanager';
 *
 * // A new DEK for this run, at key version 3, used with ChaCha20-Poly1305 (AES-256-GCM when omitted).
 * const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.ChaCha20Poly1305);
 * const writer = GoogleSecretManagerSecretPipelineWriter.create('my-project', protector,
 *   ['db-login#username', 'db-login#password', 'api-key']);  // Application Default Credentials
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
export {
  GoogleSecretManagerSecretPipelineWriter, type GoogleSecretManagerSecretPipelineWriterCreateOptions,
  type GoogleSecretManagerSecretPipelineWriterOptions, type SecretManagerClientOptions,
} from './writer.js';
export { InvalidSecretDataError, SecretsNotFoundError } from '@runsecure/hkdfguard-pipeline';
