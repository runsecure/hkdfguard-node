# @runsecure/hkdfguard-pipeline-hashicorpvault

A secret pipeline writer over HashiCorp Vault's KV secrets engine - the Node port of .NET's
`HkdfGuard.Pipeline.HashiCorpVault`. `HashiCorpVaultSecretPipelineWriter` pulls a fixed list of
secrets through Node's own HTTP client, parses each straight from the response stream, encrypts
every value at once with a `PipelineDataProtector` bound to its file name, and writes one file per
secret for `FilePerSecretCache`. It is independent of the runtime cache, and of any key ring.

A name is a secret's path, with the key to read after `#`: `myapp/db#password` reads the `password`
key of the secret at `myapp/db`, and `myapp/db` reads `defaultKey` (`value`). KV version 2 (the
default) or 1, any mount, an Enterprise namespace; the timeout, retries, agent and TLS (PEM) are the
options every HkdfGuard Vault integration shares. The token comes from a `VaultTokenSource` - a
pipeline has no key ring to protect it with - copied into a buffer zeroed after each read.

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { HashiCorpVaultSecretPipelineWriter, StaticVaultTokenSource } from '@runsecure/hkdfguard-pipeline-hashicorpvault';

// A new DEK for this run, at key version 3, used with ChaCha20-Poly1305 (AES-256-GCM when omitted).
const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.ChaCha20Poly1305);
const token = new StaticVaultTokenSource(process.env['VAULT_TOKEN'] ?? '');
const writer = new HashiCorpVaultSecretPipelineWriter(process.env['VAULT_ADDR'] ?? 'https://vault.example.com:8200', token, protector,
  ['myapp/db#username', 'myapp/db#password', 'myapp/api']);
try {
  await writer.pullSecrets();
  await writer.writeProtectedSecretFiles('/etc/hkdfguard/secrets/myapp'); // myapp__db__username, myapp__db__password, myapp__api
} finally {
  await writer.close();
  token.close();
}
// Then deliver the DEK with protector.writeDek, emit the host's KeyFiles entry (version 3,
// ChaCha20Poly1305), and close the protector: see the pipeline package's README, "Deliver the DEK".
```

A missing secret or key rejects with `SecretsNotFoundError` once every secret has been read, and
nothing can be written until a pull finds them all, unless the options hold `allowPartial: true`; Vault's refusals with `VaultRequestError`; a response that isn't Vault's JSON with
`InvalidSecretDataError`. See the module documentation (`src/index.ts`) for the details.

A mount path with a segment `sys`, `auth` or `identity` is refused, as is such a segment in the name
of a KV version 1 secret: the request could reach Vault's own API. Set
`allowReservedMountSegments` if a mount of yours is really named so below its first segment,
which is refused regardless.
`requireHttps` refuses plain http on loopback too.

Secret names follow the pipeline's naming rules: a name that holds `__`, has `_` beside `/` or `#`,
has an empty part, or has `/` or `#` in its key is refused. Where several runs or writers share a
folder, pass `{ replaceExisting: false }` to `writeProtectedSecretFiles` so none replaces another's
files. See [Name the secrets](../pipeline/README.md#name-the-secrets).
