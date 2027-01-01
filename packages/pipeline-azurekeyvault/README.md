# @runsecure/hkdfguard-pipeline-azurekeyvault

A secret pipeline writer over one Azure Key Vault - the Node port of .NET's
`HkdfGuard.Pipeline.AzureKeyVault`. `AzureKeyVaultSecretPipelineWriter` pulls a fixed list of
secrets with Get Secret (the identity needs only `get` on secrets, never `list`), encrypts every
value at once with a `PipelineDataProtector` bound to its file name, and writes one file per secret
for `FilePerSecretCache`. It is independent of the runtime cache, and of any key ring.

`Api-Key` reads a secret's whole value, `Db-Login#password` a member of a JSON object value. The
writer's own `SecretClient` has a per-retry policy that reads each response body into a buffer of the
library's own, so the value never becomes a string; `SecretClient` is handed only the secret's
identifier.

```ts
import { DefaultAzureCredential } from '@azure/identity';
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { AzureKeyVaultSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-azurekeyvault';

// A new DEK for this run, at key version 3, used with ChaCha20-Poly1305 (AES-256-GCM when omitted).
const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.ChaCha20Poly1305);
const writer = new AzureKeyVaultSecretPipelineWriter('https://myvault.vault.azure.net/', new DefaultAzureCredential(), protector,
  ['Db-Login#username', 'Db-Login#password', 'Api-Key']);
try {
  await writer.pullSecrets();
  await writer.writeProtectedSecretFiles('/etc/hkdfguard/secrets/myapp'); // Db-Login__username, Db-Login__password, Api-Key
} finally {
  await writer.close();
}
// Then deliver the DEK with protector.writeDek, emit the host's KeyFiles entry (version 3,
// ChaCha20Poly1305), and close the protector: see the pipeline package's README, "Deliver the DEK".
```

`@azure/identity` is the application's to install. See the module documentation (`src/index.ts`)
for names, options and errors.

A pull that finds secrets missing rejects with `SecretsNotFoundError`, and nothing can be written until
one finds them all, unless the writer's options hold `{ allowPartial: true }`.

The client options may not set `redirectOptions`, `allowInsecureConnection` or an `agent` that doesn't
verify certificates: no redirect is followed, and the token and the secrets travel only over https.
`tlsOptions` may hold only `ca`, `cert`, `key`, `passphrase`, `pfx` and `rejectUnauthorized: true`.

Secret names follow the pipeline's naming rules: a name that holds `__`, has `_` beside `/` or `#`,
has an empty part, or has `/` or `#` in its key is refused. Where several runs or writers share a
folder, pass `{ replaceExisting: false }` to `writeProtectedSecretFiles` so none replaces another's
files. See [Name the secrets](../pipeline/README.md#name-the-secrets).
