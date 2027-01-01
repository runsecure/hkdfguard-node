# @runsecure/hkdfguard-pipeline

The shared base of HkdfGuard's secret pipeline writers - the Node port of .NET's
`HkdfGuard.Pipeline`. A provisioning pipeline that runs before a durable KEK exists pulls a fixed
list of secrets from a secret store, encrypts each at once with a `PipelineDataProtector` bound to
its file name, keeps only the ciphertext, and writes one file per secret - the folder layout
`FilePerSecretCache` (`@runsecure/hkdfguard-cache`) reads at runtime. No key ring is involved.

- `SecretPipelineWriter`: the base every store's writer extends. It takes the secret names - `name`,
  or `name#key` for a member of a secret holding a JSON object - groups them so each secret is read
  once, names each file (`/` and `#` become `__`: `prod/app#password` is `prod__app__password`),
  refuses names `FilePerSecretCache` couldn't read, that differ only in case, or whose file name
  another name could make (see [Name the secrets](#name-the-secrets)), encrypts every value
  bound to its file name, and writes the files (UTF-8, no BOM, replacing only its own; each written
  whole to a temporary name and renamed into place, mode 0644 in a 0755 folder, so a link planted at
  a secret's path is replaced rather than written through, and a folder that is a link, or that another
  account could change, refused: on Linux and macOS by its owner, mode or access control list, which
  `@runsecure/hkdfguard-securefile`'s native add-on reads, so it must be built) - or one
  JSON file of them all (`writeJsonSecrets`, the file `JsonSecretsFileReadOnlyCache` reads), or
  either to a `Writable` such as an `ssh` child's stdin: `writeProtectedSecretFilesTo` (a PAX tar
  archive of the files, mode 0644, for `tar -x --no-same-owner -f -`) and `writeJsonSecretsTo`. A
  store's writer supplies only `readSecret`, handing values to `protect`, `protectSecret` or
  `protectKeys`.
- `PinnedBody`: reads a response body that holds a secret into a buffer of the library's own, each
  chunk zeroed once copied.
- `SecretsNotFoundError` (`ERR_HKDFGUARD_SECRETS_NOT_FOUND`): a pull found no value for some
  secrets - every one is named. The rest are kept, but every write is refused
  (`ERR_HKDFGUARD_INVALID_STATE`) until a pull finds them all, unless the writer was made with
  `allowPartial: true` (`SecretPipelineWriterOptions`), for secrets that really are optional. `InvalidSecretDataError`: a value that isn't
  UTF-8 text, a response that isn't the store's JSON, or a JSON object holding a key twice.

## Name the secrets

A file name is the secret name with each `/` and `#` replaced by `__`, and nothing else changed. So
that a file name comes from only one secret name, the writer's constructor refuses the whole list,
reading nothing, if any name:

| Rule | A name is refused if it | Refused |
|---|---|---|
| 1 | holds `__` anywhere | `a__b`, `a/b__c`, `a#b__c` |
| 2 | has `_` right beside a `/` or `#` | `a_/b`, `a/_b`, `a_#b`, `a#_b` |
| 3 | has an empty part: its store name starts or ends with `/`, or holds `//` | `/a`, `a/`, `a//b`, `a/#b` |
| 4 | has `/` or `#` in its key (the text after the first `#`) | `a#b/c`, `a#b#c` |

An `_` anywhere else is the name's own: `a_b`, `_a/b` (`_a__b`), `a/b_` (`a__b_`) and
`orders_db/api_key#value_1` (`orders_db__api_key__value_1`) are accepted, if the store allows `_`.

The one pair these rules leave is `a/b` (the secret at the path `a/b`) and `a#b` (the key `b` of the
secret `a`): both write `a__b`. One writer refuses the two together, as it refuses any two names
whose file names differ only in case (`item` and `ITEM`). Across writers or runs that share a
folder, pass `{ replaceExisting: false }`:

```ts
await writer.writeProtectedSecretFiles(folder, { replaceExisting: false });
```

Then nothing is written if any of the writer's files is already in the folder (as a file, folder,
link or anything else, in any case), and the call rejects with an `EEXIST` error naming them. Each
file is also linked into place rather than renamed, so one that appears after that check isn't
replaced either. The default, `true`, replaces each file, as before. Clear the folder before writing
the next release into it.

`writeJsonSecrets` and the stream writers take no such option. The remote `tar` that unpacks
`writeProtectedSecretFilesTo`'s archive replaces files itself: where runs share a folder, unpack
into one just emptied, or add GNU tar's `--keep-old-files`.

Values never become JavaScript strings: each is kept as UTF-8 bytes, checked byte by byte to be
UTF-8 (never decoded), handed to the protector and zeroed.

| Store | Writer's package |
|---|---|
| HashiCorp Vault (KV 1 or 2) | `@runsecure/hkdfguard-pipeline-hashicorpvault` |
| AWS Secrets Manager | `@runsecure/hkdfguard-pipeline-awssecretsmanager` |
| Azure Key Vault | `@runsecure/hkdfguard-pipeline-azurekeyvault` |
| Google Cloud Secret Manager | `@runsecure/hkdfguard-pipeline-googlesecretmanager` |

```ts
import type { SecretPipelineWriter } from '@runsecure/hkdfguard-abstractions';

// Any store's writer, created with the secret names and a PipelineDataProtector.
export async function provision(writer: SecretPipelineWriter, folder: string): Promise<void> {
  try {
    await writer.pullSecrets(); // rejects with SecretsNotFoundError if any is missing, and nothing can then be written
    await writer.writeProtectedSecretFiles(folder); // one file per secret, for FilePerSecretCache
    // or: await writer.writeJsonSecrets(`${folder}/secrets.json`); // one JSON file, for JsonSecretsFileReadOnlyCache
  } finally {
    await writer.close();
  }
}
```

## Deliver the DEK

On Linux, `@runsecure/hkdfguard-cryptoprovider-pipelineagent`'s `PipelineAgent` can go where the protector does:
the native `hkdfguard-pipeline` tool then holds the DEK and seals it to the hosts, and it never enters
Node. The rest of this section is for a `PipelineDataProtector`.

`PipelineDataProtector` (in `@runsecure/hkdfguard-cryptoprovider-managed`) makes a new DEK for each
run. That DEK exists only in the pipeline's memory until the host wraps it, so never write it to a
secret store, a pipeline variable, an artifact, a cache or a log. `writeDek` writes it, as base64
with no line ending, to the standard input of the `hkdfguard` command that delivers it. It is always
the DEK, never the ChaCha20-Poly1305 key derived from it: the host derives that itself.

- **Signed delivery (recommended wherever the host supports it):** in the pipeline,
  `hkdfguard seal-dek -sn <service> --to <host EK> --to-fingerprint <fp> --expires-in <duration> --dek-stdin --out <envelope>`
  seals the DEK for one host. On the host, `hkdfguard wrap -kf <key file> -sn <service> --dek-envelope-file <envelope>`
  writes the key file.
- **Plaintext delivery:** on the host itself, `hkdfguard wrap -kf <key file> -sn <service> --dek-stdin`.

`wrap` writes key files only beneath the native policy's key file roots, so use a folder per service,
such as `/etc/hkdfguard/keys/com.company.orders/`. After the host accepts an envelope dated ahead of
its clock (within the allowed skew), it refuses a correctly dated one as `ENVELOPE_REPLAYED` until
its clock passes the earlier envelope's `created_at`; the refusal says when. A pipeline that retries
delivery waits at least that long.

Neither the key file nor the envelope records the key's version or algorithm, so the pipeline emits
them as the host's `KeyFiles` entry, beside the key file. That way the two can't be set by hand and
drift apart:

```ts
import { spawn } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { AeadAlgorithm, aeadAlgorithmName } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';

const service = 'com.company.orders';
const keyFilePath = `/etc/hkdfguard/keys/${service}/orders-v7.key`;
const protector = new PipelineDataProtector(new DefaultFormatProvider(), 7, AeadAlgorithm.ChaCha20Poly1305);
try {
  // ... pull and write the secrets with a SecretPipelineWriter over `protector` ...

  // Plaintext delivery, on the host: the DEK goes straight to hkdfguard wrap's standard input.
  const wrap = spawn('hkdfguard', ['wrap', '-kf', keyFilePath, '-sn', service, '--dek-stdin'], { stdio: ['pipe', 'inherit', 'inherit'] });
  const exited = new Promise((resolve, reject) => { wrap.once('error', reject); wrap.once('close', resolve); });
  await protector.writeDek(wrap.stdin);
  wrap.stdin.end();
  if (await exited !== 0) throw new Error('hkdfguard wrap failed');

  // The host's KeyFiles entry: this key file, at this run's version, with this run's algorithm.
  const entry = { Version: protector.keyVersion, Path: keyFilePath, Algorithm: aeadAlgorithmName(protector.algorithm) };
  await writeFile('keyfiles-entry.json', JSON.stringify(entry, null, 2));
} finally {
  protector.close(); // zeroes the DEK, the ChaCha20-Poly1305 key and the base64 buffer
}
```

Deploy the run's values and its key file together: at a new key version, or by replacing a
version's key file and every value under it in the same deployment.
