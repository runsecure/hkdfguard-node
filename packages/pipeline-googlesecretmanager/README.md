# @runsecure/hkdfguard-pipeline-googlesecretmanager

A secret pipeline writer over one Google Cloud project's Secret Manager - the Node port of .NET's
`HkdfGuard.Pipeline.GoogleSecretManager`. `GoogleSecretManagerSecretPipelineWriter` pulls a fixed
list of secrets' latest versions with AccessSecretVersion (the principal needs only
`secretmanager.versions.access`), checks each payload against its CRC32C and the secret it names,
encrypts every value at once with a `PipelineDataProtector` bound to its file name, and writes one
file per secret for `FilePerSecretCache`. It is independent of the runtime cache, and of any key ring.

`api-key` reads the whole payload, `db-login#password` a member of a JSON object payload. The call
is made on the client's gRPC stub with the writer's own response deserializer, so the payload never
becomes a protobuf message or a string; it and the message gRPC received are zeroed.

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { GoogleSecretManagerSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-googlesecretmanager';

// A new DEK for this run, at key version 3, used with ChaCha20-Poly1305 (AES-256-GCM when omitted).
const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.ChaCha20Poly1305);
// A client of its own, signed in with Application Default Credentials (Workload Identity on GKE);
// or pass a SecretManagerServiceClient of yours to the constructor.
const writer = GoogleSecretManagerSecretPipelineWriter.create('my-project', protector, ['db-login#username', 'db-login#password', 'api-key']);
try {
  await writer.pullSecrets();
  await writer.writeProtectedSecretFiles('/etc/hkdfguard/secrets/myapp'); // db-login__username, db-login__password, api-key
} finally {
  await writer.close();
}
// Then deliver the DEK with protector.writeDek, emit the host's KeyFiles entry (version 3,
// ChaCha20Poly1305), and close the protector: see the pipeline package's README, "Deliver the DEK".
```

See the module documentation (`src/index.ts`) for names, options, retries and errors.

A pull that finds secrets missing rejects with `SecretsNotFoundError`, and nothing can be written until
one finds them all, unless the writer's options hold `{ allowPartial: true }`.

Secret names follow the pipeline's naming rules: a name that holds `__`, has `_` beside `/` or `#`,
has an empty part, or has `/` or `#` in its key is refused. Where several runs or writers share a
folder, pass `{ replaceExisting: false }` to `writeProtectedSecretFiles` so none replaces another's
files. See [Name the secrets](../pipeline/README.md#name-the-secrets).
