# @runsecure/hkdfguard-pipeline-awssecretsmanager

A secret pipeline writer over AWS Secrets Manager - the Node port of .NET's
`HkdfGuard.Pipeline.AwsSecretsManager`. `AwsSecretsManagerSecretPipelineWriter` pulls a fixed list
of secrets with `GetSecretValue` (the principal needs only `secretsmanager:GetSecretValue`), encrypts
every value at once with a `PipelineDataProtector` bound to its file name, and writes one file per
secret for `FilePerSecretCache`. It is independent of the runtime cache, and of any key ring.

`prod/api-key` reads the whole SecretString, `prod/app#password` a member of a key/value secret -
both from one call per secret. A SecretBinary is refused: the protector encrypts text. Each
`GetSecretValueCommand` carries a middleware of its own that reads the response body into a buffer
of the library's own and hands the SDK `{}` in its place, so the value never becomes a string.

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { AwsSecretsManagerSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-awssecretsmanager';

// A new DEK for this run, at key version 3, used with ChaCha20-Poly1305 (AES-256-GCM when omitted).
const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.ChaCha20Poly1305);
// A client of its own, credentials from the SDK's default chain (IRSA or EKS Pod Identity on EKS);
// or pass a SecretsManagerClient of yours to the constructor.
const writer = AwsSecretsManagerSecretPipelineWriter.create(protector, ['prod/app#username', 'prod/app#password', 'prod/api-key'],
  { region: 'us-east-1' });
try {
  await writer.pullSecrets();
  await writer.writeProtectedSecretFiles('/etc/hkdfguard/secrets/myapp'); // prod__app__username, prod__app__password, prod__api-key
} finally {
  await writer.close();
}
// Then deliver the DEK with protector.writeDek, emit the host's KeyFiles entry (version 3,
// ChaCha20Poly1305), and close the protector: see the pipeline package's README, "Deliver the DEK".
```

See the module documentation (`src/index.ts`) for names, errors and who owns the client.

A pull that finds secrets missing rejects with `SecretsNotFoundError`, and nothing can be written until
one finds them all, unless the writer's last argument, its options, is `{ allowPartial: true }`.

A request to an `http` endpoint other than loopback, or through an `https.Agent` that doesn't verify
the server's certificate, is refused before it is sent.

Secret names follow the pipeline's naming rules: a name that holds `__`, has `_` beside `/` or `#`,
has an empty part, or has `/` or `#` in its key is refused. Where several runs or writers share a
folder, pass `{ replaceExisting: false }` to `writeProtectedSecretFiles` so none replaces another's
files. See [Name the secrets](../pipeline/README.md#name-the-secrets).
