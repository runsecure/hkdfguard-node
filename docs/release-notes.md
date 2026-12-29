# Release notes

## 0.9.4 (pre-release)

The native HkdfGuard libraries now do the encryption and decryption. On a host, every data
encryption key (DEK) stays inside the native library, in protected memory, and Node never sees it
or reads a key file. Every DEK, from any pipeline, reaches the host through the `hkdfguard` tool,
and certificate passwords on Linux come from `hkdfguard protect`. Each key uses AES-256-GCM or
ChaCha20-Poly1305. This release matches the .NET port's 0.9.4: values, key files and the
`KeyFiles` configuration entry are interchangeable between them.

### Host requirements

- **The native library 0.9.4 or later** on every host: Linux, macOS and Windows. The loader
  refuses anything older. On Linux the version is the one the library states itself, which it does
  from 0.9.5 on. For 0.9.4 it is that of the dpkg or RPM package that owns the file, so a 0.9.4 library
  copied from the container overlay image or the tarball is refused; 0.9.5's loads. A library
  that reports 0.9.4 but lacks the encrypt and decrypt functions fails with
  `UnsupportedPlatformError`.
- **Key files wrapped by 0.9.4.** Its wrapped payload records when the DEK was created. A key file
  or protected-secret file written by an earlier build fails with `KeyFileRefusedError`
  (`ERR_HKDFGUARD_INVALID_KEY_FILE`, status -35, "must be wrapped again"). Deliver the DEK to
  `hkdfguard wrap` again, or redeploy.
- **Key files beneath a key file root.** The library opens a key file or protected-secret file only
  beneath a folder its policy allows: on Linux `[key_files] roots`, by default `/etc/hkdfguard/keys`
  and `/var/lib/hkdfguard/keys`; on macOS `KeyFileRoots`, by default
  `/Library/Application Support/HkdfGuard/keys` (and `~/.hkdfguard` with no policy installed); on
  Windows `KeyRootPaths`, by default `%SystemDrive%\HkdfGuardKeys`. Any other path fails with
  `KeyFileRefusedError` (`EACCES`, status -40, `FileOutsideRoots`). Give each service its own
  folder there, such as `/etc/hkdfguard/keys/com.company.orders/`, or add its folder to the roots.
  Setting the roots replaces the defaults.

### Packages

| Package | Change |
|---|---|
| `@runsecure/hkdfguard-native` | **New.** `NativeCryptoProviderFactory` (key files and native ephemeral keys), `NativeCryptoProvider`, `NativeSecretSource` and `NativeKeyError` |
| `@runsecure/hkdfguard-native-interop` | **Renamed** from `@runsecure/hkdfguard-keywrapping-native-v1`. Loads the native library, with its load protections, and binds its C API: `HkdfGuardNative`, `Status`, `NativeCapabilities`, `hardenProcess`, `allowMacUserInstall`. `NativeKeyWrapperV1` is gone |
| `@runsecure/hkdfguard-cryptoprovider-managed` | **Renamed** from `@runsecure/hkdfguard-cryptoprovider-aesgcm256`. In-memory keys: `ManagedCryptoProviderFactory`, `InMemoryCryptoProvider`, and `PipelineDataProtector` (was `AesGcmPipelineDataProtector`) |
| `@runsecure/hkdfguard-cryptoprovider-pipelineagent` | **New.** `PipelineAgent`: on Linux, a pipeline's secrets encrypted and its DEK sealed by the native `hkdfguard-pipeline` tool (0.9.5 or later), so the DEK never enters Node |
| `@runsecure/hkdfguard-keywrapping-awskms`, `-azurekeyvault`, `-googlekms`, `-hashicorpvault` | **Removed.** A DEK from any secret store's pipeline is delivered to the host and wrapped there. See [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) |

The removed and renamed packages are deprecated on npm, each pointing to its replacement. For
certificate passwords, see [Protect a certificate's password](how-to/protect-a-certificate-password.md).

### Building a ring

```ts
import { buildKeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';

const ring = await buildKeyRing({
  serviceName: 'com.company.orders',
  cryptoProviderFactory: new NativeCryptoProviderFactory(),
  keyFiles: { 1: '/etc/hkdfguard/keys/com.company.orders/v1.key' },   // AES-256-GCM by default
  ephemeralKeys: [2],
});
```

- `algorithm` sets the ring's default algorithm, which is `AeadAlgorithm.Aes256Gcm` if not set. A
  key file can be `{ path, algorithm }` and an ephemeral key `{ version, algorithm }` to name their
  own. `ephemeralKeyStorage` (`'Managed'` or `'Native'`) chooses managed or native ephemeral keys.
  The JSON options have the same settings: `Algorithm`, `EphemeralKeyStorage`, and
  `KeyFiles: [{ Version, Path, Algorithm }]`.
- `serviceName` is required whenever the ring has a key file or a native ephemeral key.
- `buildKeyRing` opens each key file in the native library straight away. A missing, untrusted or
  unusable key file fails the build, not the first encrypt. It also refuses the same key file (by
  full path) at two versions.
- **Removed:** `keyWrapper`, `keyRefreshInterval`, `refreshFailurePolicy` and `keyFileMaxAgeDays`
  (and `KeyRefreshInterval`, `KeyFileMaxAgeDays` in the JSON options, which are now refused like
  any unknown field). The native policy owns refresh and key age.
- `CryptoProvider` and `DataEncryptionKey` work in value form (below), and `CryptoProviderFactory`
  is `openKeyFile`, `createNativeEphemeral` and `createEphemeral`. A custom provider or factory
  must be rewritten.

### Set in the native policy, not in Node

- **Refresh and fail-open.** The library refreshes each key's session itself, under the
  `[session]` table: `refresh_seconds` (60 by default), `max_refresh_failures` (3),
  `allow_fail_open` and `idle_seconds` (900). While a key is suspended, every encrypt and decrypt
  throws `KeyAccessSuspendedError`, which says to see the native audit log.
- **Key age.** The `[payloads]` limits measure the DEK's own authenticated creation time:

  ```toml
  [payloads]
  encrypt_max_age_seconds = 31536000   # stop encrypting with a DEK after a year
  ```

  Past it, encrypt throws `EncryptionLimitReachedError`, and values still decrypt.
  `max_age_seconds` stops decryption too. Neither limit is set by default. When a limit is
  reached, the library writes audit event 2014. With native ephemeral keys, set the rotation
  interval below `encrypt_max_age_seconds`.
- **Session limits.** Each native ephemeral key is one wrapped-key session, and the policy's
  `[session] max_wrapped_sessions` (16 by default) caps them per process: keep it above the
  process's total, at most `retention / interval` (rounded up) `+ 2` per ring while a rotation
  creates its key (3 with the defaults).

### Values

The stored format is unchanged: `enc::v<n>::<base64>`. Inside Node, a ciphertext is held as its
value: the base64 of `nonce ‖ ciphertext ‖ tag` as ASCII bytes, exactly the text after
`enc::v<n>::`, which the native library reads and writes directly. `DefaultFormatProvider.parse`
now refuses base64 that isn't canonical (missing padding, other characters, or non-zero unused
bits) with `InvalidFormatError`, as the native library does. Values written by 0.9.2 read back
unchanged; the repository's compatibility corpora check it.

### Features

- **ChaCha20-Poly1305** alongside AES-256-GCM, chosen per key: native keys, managed keys and the
  pipeline. A ChaCha20-Poly1305 value from the pipeline decrypts on the host, and in every port.
  Every consumer of a key file must configure the algorithm that came with it: a wrong one fails
  every value with `AuthenticationFailedError`, never wrong plaintext.
- **Native ephemeral keys** (`ephemeralKeyStorage: 'Native'`): the library generates and wraps the
  DEK, and the ring holds only the wrapped payload. A copy of that payload still opens for as long
  as the KEK exists. Managed ephemeral keys remain the default, and are protected only by the
  process's memory.
- **Early rotation.** When the current ephemeral key can no longer encrypt, the ring rotates at
  once instead of waiting for its schedule.
- **Signed DEK delivery.** `PipelineDataProtector.writeDek` feeds `hkdfguard seal-dek`. The host's
  `hkdfguard wrap --dek-envelope-file` accepts the envelope only from a signer its policy pins.
- **`NativeSecretSource`** for certificate passwords, on Linux only (macOS and Windows keep the
  certificate in the keychain or certificate store, which needs no password). Secret names are
  1-64 lowercase `[a-z0-9._-]`.
- **`HkdfGuardNative.capabilities`**, which reports what the installed library supports.
- **Certificate pins.** An optional store `Issuer` (a distinguished name, compared as `Subject` is)
  and an optional top-level `Thumbprint` (SHA-1 or SHA-256; case, spaces, `:` and `-` ignored).
  A store certificate must meet every pin given; with a `Thumbprint`, a store's `Subject` may be
  left out, and a file or Linux certificate that isn't the one pinned is refused. .NET has
  `Thumbprint` too, but no `Issuer`.
- **`NativeSessionMemory.reserve(sessions)`** in `@runsecure/hkdfguard-native-interop`. On Windows
  it raises the process's working set by 4 KiB plus 28 KiB per session, so that more than about six
  keys can be held at once without status -118 (`memoryProtectionFailed`); elsewhere it does
  nothing. Windows refusing throws `WorkingSetError` and changes nothing. The -118 error on Windows
  now points to it. Python has the same; .NET's guide raises `Process.MinWorkingSet` instead.

- **The secret-store caches remember a missing secret for 5 seconds.** Every lookup of a name the
  store doesn't hold, or of a key its secret lacks, used to call the store again. Now one call
  answers for `missLifetimeMs`, an option of every remote cache: 5,000 by default, at most an hour,
  and 0 for the old behaviour. So a secret created after a lookup missed it can take up to 5 seconds
  to appear. A failed fetch is never remembered, and at most 1,024 names are. As in every port.

### Fixes

- **Windows: ending a Worker while a trusted file is being opened no longer risks a crash.** An open
  that finished on one of securefile's two open threads could be handed to an environment that had
  just ended, or run code of an add-on already unloaded. Each open is now let go when its
  environment ends, and its handle closed.
- **A pipeline writer won't write an incomplete set.** After a pull rejected with
  `SecretsNotFoundError`, the secrets it had found could still be written, so a pipeline that carried
  on delivered a set with some missing. Every write is now refused until a pull finds them all, unless
  the writer is made with `allowPartial: true` (`SecretPipelineWriterOptions`).
- **A pipeline writer checks its folders' access control lists on Linux and macOS**, not only their
  owner and mode, so a list letting another account change the folder is refused. securefile's
  native add-on reads the list, so the add-on must be built where the pipeline runs.
- **AWS and Azure: a connection that wouldn't protect the secret is refused**, by the caches and the
  pipeline writers: plain http (loopback aside, for AWS), and an agent, or
  `NODE_TLS_REJECT_UNAUTHORIZED=0`, that turns certificate verification off. The Azure ones follow no
  redirect, and refuse `redirectOptions` and `allowInsecureConnection`. `tlsOptions` may hold only `ca`,
  `cert`, `key`, `passphrase`, `pfx` and `rejectUnauthorized: true`: any other member could turn off
  certificate checks or connect elsewhere.
- **Vault: a request can't be steered to Vault's own API.** A mount path with `sys`, `auth` or
  `identity` as any segment, not only the first, is refused, and so is a KV version 1 secret path with
  one, unless `allowReservedMountSegments` is set. It never allows one as a mount path's first segment.
  The cache rejects a lookup of such a secret path with `InvalidArgumentError`; it doesn't report it
  missing, so a collection doesn't go on to a later source.
- **Vault: the environment can't choose the CA unasked.** `VAULT_CACERT`, `VAULT_CAPATH` and
  `VAULT_CACERT_BYTES` are refused by `fromEnvironment` without `allowCaFromEnvironment: true`, and
  warned of (`HKDFGUARD_VAULT_CA_FROM_ENVIRONMENT`) with it.
- **Vault: `requireHttps`** refuses http on loopback too, in `VaultClient`, the cache and the writer.
- **Vault: an `agent` with a `checkServerIdentity` of its own is refused**, as it replaces the check of
  Vault's host name.
- **Vault: options are read only from the object given.** An unknown request option is refused, and
  what `Object.prototype` was polluted with is not read as a setting, an environment variable or, on
  Node 22, a request option.
- **Vault: PEM in memory is at most 1 MiB, and read in linear time.** Text repeating a certificate's
  first line without its last took time quadratic in its length.
- **Text with half of a surrogate pair is refused** by `encrypt`, `setText` and Vault's paths, with
  `InvalidArgumentError`. It has no UTF-8, so it was changed to U+FFFD without notice.
- **`FilePerSecretCache` lists its folder at most every five seconds**, where each lookup of a missing
  name listed it again. A file added later is found within that time.
- **`ResolvingProtectedCacheCollection` finds an override added later.** Once a source had answered a
  value without items, sources before it were no longer asked. Only the first source's answer is
  remembered now. A lookup's `signal` also reaches the sources of a template's items.
- **A `pkcs11:` key URI holding the token's PIN is refused.** A Linux `KeyUri` with a `pin-value`
  attribute, in the path or the query, in any case or percent-encoded, now fails validation on every
  host, without the URI being quoted: it put the PIN in the configuration. Name a file only the
  service can read with `pin-source=file:...`, or set the PIN in pkcs11-provider's configuration.
  Python made the same change.
- **Windows: seven more class-wide principals are refused as a `KeyFileTrust`**: Self, Restricted,
  Write Restricted, IUSR, IIS_IUSRS, Pre-Windows 2000 Compatible Access and Authentication authority
  asserted identity. Each stands for every account of a kind (every anonymous IIS request, every IIS
  application pool, every process with a restricted token), not one service. Go refuses the same.
- **JSON naming a member twice in one object is refused.** `flattenJson` (with
  `DuplicateKeyError`), `keyRingOptionsFromJson` and `certificateOptionsFromJson` (with
  `InvalidArgumentError`) took the last of the two, as `JSON.parse` does, so a reviewer reading the
  first saw a value that wasn't used. An exact duplicate anywhere in the document now fails, naming
  the member but no value; .NET's configuration refuses one too. Go made the same change.
- **Vault: a redirect to another port of the address's host isn't followed.** With
  `followRedirects`, the address's own host was trusted on any port, so a node (or anything able to
  answer as it) could send the token to whatever else listened on that machine. The address's host
  is now followed only on its own port; a host `redirectHosts` names is still followed on any port.
- **Vault: unwrap is never retried under a namespace, and neither is rewrap.** The retry policy
  recognised `sys/wrapping/unwrap` only at the root, so `ns1/sys/wrapping/unwrap`, or the same path
  under an address with a path prefix, was replayed after a lost answer. Both, and
  `sys/wrapping/rewrap` (whose token can also be used once), are now never retried.
- **Vault: a response is refused past a million JSON values** (`MAX_JSON_VALUES`), with a
  `VaultJsonError`. A body within `maxResponseBytes` could hold millions of tiny values, each of
  which the reader allocated. Python has the same limit.
- **Vault: TLS 1.2 is the minimum.** The client's agents, and the secure context built for
  `tls`, set `minVersion: 'TLSv1.2'`, so `--tls-min-v1.0` or a lowered `tls.DEFAULT_MIN_VERSION`
  no longer lets them speak TLS 1.0 or 1.1. An `agent` of your own that would is refused. Go made
  the same change. That includes a `secureProtocol` other than `TLSv1_2_method` or
  `TLSv1_2_client_method`: `TLS_method` and `TLS_client_method` have no minimum.
- **Vault: an `agent` of your own must set `rejectUnauthorized: true`.** One that left it out
  verified Vault's certificate only by Node's default, which `NODE_TLS_REJECT_UNAUTHORIZED=0` turns
  off for the whole process, with no warning logged; one with `false` didn't verify at all. Both
  are now refused, by `VaultClient`, the secret cache and the pipeline writer. Skip verification
  with `tls.insecureSkipVerify`, which warns. The agent is checked again before every request, so
  changing its options afterwards fails requests rather than weakening them.
- **Vault: a read that issues a credential isn't replayed.** A GET of `<engine>/creds/<role>`,
  `aws/sts/<role>`, or a Google Cloud roleset, static-account or impersonated-account `key` or
  `token`, issues a new credential and lease each time, so a replay after a lost answer, 500, 502
  or 504 left live credentials nobody held. These reads are now retried as writes are, only when
  Vault provably didn't act on them; the segments are matched under any mount path. The legacy
  `cubbyhole/response` read, which uses a wrapping token once, is never retried, as unwrap isn't.
  Other dynamic-secret paths need a `checkRetry` of your own.
- **Vault: a path must be printable ASCII, and only a request's own failure is retried.** A line
  break in a generic `read`, `write`, `list` or `delete` path was refused by Node only as the
  request was made, then retried as a network failure and logged raw. Such a path is now refused
  before anything is sent: percent-encode spaces, control characters and non-ASCII. A failure
  before the request goes out, such as a token the protector can't decrypt, is no longer retried,
  and paths in log lines and errors have control characters escaped.
- **Vault: an empty name is refused.** A generated method's single-segment parameter, such as
  `transitRotateKey('')`, built `transit/keys//rotate`, which Go's router can redirect to the
  sibling `transit/keys/rotate`.
- **Azure Key Vault: a value in a failed response no longer reaches an error.** The cache and the
  writer took the secret out of a 200 response only. Any other answer went to `SecretClient` as it
  was, and its error, which logs and error reporters print, carried the body: a hostile or
  misconfigured endpoint answering 203, or an error, with `{"value": ...}` put the value there.
  **Every answer now has a top-level `value` blanked**, and a body that isn't a JSON object is
  replaced by `{}`; Key Vault's own error codes and messages are kept. Python made the same change.
- **Azure Key Vault: `vaultUrl` must be an https origin, and the challenge check can't be turned
  off.** A `vaultUrl` that isn't https, or that holds credentials, a path, a query or a fragment, now
  throws `InvalidArgumentError`, without quoting it. `clientOptions.disableChallengeResourceVerification`
  set to anything but `false` is refused: without that check, a URL that isn't Key Vault's is sent
  the bearer token.
- **macOS: the native loader no longer trusts a folder administrators can rearrange.** `/`, `/Library`,
  `/Library/Application Support` and `/Users` could be writable by `wheel` or `admin`, so a process
  of an administrator's could, with no password, rename the install's folder aside between its
  verification and its loading. **Group write is now accepted there only if the folder is also
  sticky, and an extended ACL entry for a group is refused on every folder.** The folders macOS
  27.3 ships pass as they are. If one is refused, run `sudo chmod g-w` on it, or `chmod -a` for an
  ACL entry.
- **macOS: an ACL entry granting only a generic right is seen.** The securefile checks and the native
  loader read each extended-ACL entry's rights through libc, which has no names for the generic
  rights. An entry granting only `GENERIC_WRITE` or `GENERIC_ALL`, which the kernel honours and
  `ls -le` shows as granting nothing, let whoever it named write a trusted file or the native library
  unseen. Each entry's rights word is now read whole, and those rights, or any right the check
  doesn't know, count as write. Go made the same change.
- **macOS: an ACL whose first entry can't be read is refused.** Both took a failure reading the first
  entry for an empty ACL. macOS reports a path with no entries as having no ACL at all, so such a
  failure now refuses the path, as does an ACL whose entries don't match its stored form.
- **macOS: every `DYLD_*` variable is refused, and the native library's dependencies are checked.**
  The loader refused eight named `DYLD_*` variables, so others such as `DYLD_ROOT_PATH` and
  `DYLD_SHARED_CACHE_DIR` were allowed. **Any `DYLD_*` variable but the `DYLD_PRINT_*` diagnostics
  now refuses the load, checked first, before the add-on loads.** Every image the library names
  must be an absolute path in dyld's shared cache, and after loading each must be loaded under that
  name. A universal library with more than one arm64 slice is refused (before, the lowest version
  among them had to meet the minimum), and the version and dependencies are read again from the
  image dyld mapped, so the slice checked is the slice that runs. Python made the same change.
- **The Linux native loader works on arm64.** On arm64, glibc's dependency listing starts with an
  entry that has no name (the listed library itself). The loader refused it as a line it couldn't
  read, so it refused the native library on every arm64 Linux host. That entry, exactly
  `(0x<hex>)`, is now skipped; every other line is read as before.
- **The Linux native loader refuses a dynamic-linker variable it can't read.** `LD_LIBRARY_PATH`,
  `LD_PRELOAD` and `LD_AUDIT` (and `GLIBC_TUNABLES` for the dependency listing), as the process
  started with them, were decoded lossily, so a path that wasn't UTF-8 was checked as a different
  path, which usually didn't exist and so passed. Such a value is now refused with
  `UntrustedError`, naming the variable without quoting it. Other variables are never decoded.
- **Linux: the executable's `DT_RPATH` is checked** before the native library loads, as
  `LD_LIBRARY_PATH` is. The dynamic linker searches it for the library's dependencies, but the
  dependency listing can't show it. A folder on it that others could write, an empty or relative
  entry, or a token other than `$ORIGIN` refuses the load with `UntrustedError`. An executable with a
  `DT_RUNPATH` isn't affected. As in the .NET port.
- **Windows: more revocation answers refuse the native library.** The revocation pass refused only
  `CERT_E_REVOKED`. It now also refuses `CRYPT_E_REVOKED`, and `TRUST_E_EXPLICIT_DISTRUST`, a signing
  certificate in the machine's Untrusted Certificates store. An offline host still loads it.
- **A certificate file that also holds a private key is refused (breaking).** `File.Path` in PEM format
  and `Linux.CertificateFile` are for certificates alone. A combined certificate-and-key PEM used to
  load, its key ignored; it now fails with `InvalidCertificateFileError`. Move the key to its own file
  (`File.KeyPath`) or provider. As in the .NET port.
- **A PKCS#12 file is held to its protection even when its key isn't read (breaking).** A Vault trust
  store, or a certificate file read with `RequirePrivateKey` off, that holds a private key in the clear
  used to load, the key ignored; it is now refused. So is a certificate file read with no password that
  has no integrity MAC, unless `AllowUnprotectedPrivateKey` is set. As in the .NET port.
- **On macOS, an extended ACL counts as permissions in the native loader.** The loader checked only
  owners and mode bits, so `chmod +a "everyone allow write"` on the library or a folder above it
  went unseen. An ACL entry that lets anyone but the install's owners change a component (write,
  append, add or delete entries, write attributes or the ACL, change the owner) now refuses it, as
  the same grant in the mode bits would. Entries that deny, that only grant reading, or that only pass to
  new children are ignored.
- **The macOS native loader checks revocation.** After the code-signature check, a second pass asks
  Apple's servers whether the signing certificate, or the notarization, has been revoked, and
  refuses the library if so. As on Windows, a host that can't reach them still loads it.
- **Remote cache secret bodies refuse a secret property in another case.** `SecretJsonBody`
  matched `SecretString`, `SecretBinary` and path steps by exact case, and skipped a property that
  differed only in case, which an SDK might still have read. Such a property is now refused with
  `InvalidSecretDataError`; other properties are left alone, as before.
- **AWS and Azure responses must be for the secret asked for.** The caches and pipeline writers
  check the response's secret name (Secrets Manager's `Name`, exactly; Key Vault's `id`, ignoring
  case as Key Vault does) and throw `InvalidSecretDataError` otherwise, keeping nothing from it.
- **Vault errors keep secrets out of logs.** An environment variable the client can't parse
  (`VAULT_ADDR` can hold credentials) is named, with what was expected, but not quoted, and its
  parse error is no longer chained. A response body that isn't Vault's error list is no longer
  quoted in `VaultResponseError`'s message; it's in `rawResponseBytes`. `requestUrl` and
  `redirectLocation` on Vault's errors hold no query, fragment or user info.
- **`ProtectedCache` values no longer expire with their key.** A value the application added was
  encrypted under the current ephemeral key and was reported missing once that key retired. Now the
  cache re-encrypts every value under the new key each time the ring rotates, while the old key
  still decrypts. The ring tells it through the new `KeyRing.addRotationCallback`. The
  re-encryption is recorded as the `hkdfguard.cache.re_encrypt` span and operation.
- **Pipeline secret names can no longer make the same file name.** A pipeline file name is the
  secret name with each `/` and `#` replaced by `__`, so `a/b`, `a#b` and `a__b` all wrote `a__b`,
  and runs sharing a folder could replace each other's values. `SecretPipelineWriter` now refuses a
  name that holds `__`, has `_` beside `/` or `#`, has an empty part (a leading or trailing `/`, or
  `//`), or has `/` or `#` in its key. File names are unchanged for every other name. The one pair
  left, `a/b` and `a#b`, is refused within one writer, and the new
  `writeProtectedSecretFiles(folder, { replaceExisting: false })` writes nothing if any of its
  files is already in the folder. See [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets).
- **An escaped item in a template now always reads as literal text.** In a template source,
  `$${name}` reads as `${name}`. A value whose only items were escaped was returned with the `$$`
  still in it, because it wasn't run through the resolver; now it is.
- **Only a template source's values are templates (breaking).** `ResolvingProtectedCacheCollection`
  read every value from every source as a template, so whoever could write any one value could
  name, and read through it, any secret the application could. A secret that merely held `${...}`,
  such as a generated password, was rewritten, and part of it was sent to the sources as a lookup
  name. Now `add(source)` registers a plain source, whose values are returned exactly as stored and
  never looked into. The new `addTemplateSource(source)` registers one whose values may be
  templates. Both kinds answer names and supply a template's items. This is .NET's split. Move
  each source that holds templates to `addTemplateSource`.
- **A certificate's bytes are read as one certificate.** node:crypto's `X509Certificate` reads a PEM
  block before DER, so a DER certificate holding another certificate's PEM text, in an extension's
  value say, parsed there as that other certificate. The certificate options loader took the
  subject and validity from the outer certificate but the public key, chain and key match from the
  hidden one. The Vault client trusted the hidden one as a trust store's CA. Both now hand
  node:crypto each certificate as a PEM block of its own, and refuse one whose parse doesn't encode
  to exactly the bytes given. A certificate file (`File.Path` in PEM format, or
  `Linux.CertificateFile`) is also told apart as DER by its first byte, not by searching it for
  `-----BEGIN`, which read such a DER file as the hidden certificate.
- **A provider key refuses PKCS #1 v1.5 decryption itself.** With a `tpm2` or `pkcs11` provider key,
  the refusal was left to Node's implicit-rejection check, which a provider that ignores the
  parameter, or `--security-revert=CVE-2023-46809`, gets past; the TPM or token then answered bad
  padding with an error of its own, Bleichenbacher's oracle. It is now refused before the key sees
  the ciphertext, as a Windows or macOS store key already was. Decrypt with OAEP.
- **A pinned trust-only certificate is trusted alone.** With `Thumbprint` and no private key, the
  pin was checked against the file's first certificate, but `createSecureContext` trusted every
  certificate in the PEM bundle or PKCS#12 file. The rest of the file is now dropped (`chain` is
  empty), as the README already said.
- **BER constructed strings and indefinite lengths are bounded in total.** A PKCS#12 file of nested
  constructed OCTET STRINGs, or of empty elements under indefinite lengths, kept every container
  under the 4,096-element cap and still cost tens of megabytes or seconds of CPU before the MAC was
  checked. A constructed string now joins at most 65,536 segments across all its levels, without
  a buffer per segment; one read walks at most 65,536 elements; and an indefinite length is held to
  4,096 elements as it is read.
- **A Vault name can no longer reach a sibling endpoint.** A generated method escaped a `/` in a
  path parameter as `%2F`, which Vault decodes back before routing, so
  `transitCreateKey('victim/rotate', {})` rotated the key `victim`. A parameter that names one item
  (a key, a role, a user name) now refuses `/` and `%2F` with `InvalidArgumentError`, sending
  nothing. A KV or cubbyhole secret's `path`, and `mountPath`, still keep theirs.
- **`invalidate` on a resolving collection forgets every spelling of a name.** Names are matched
  exactly, but most sources ignore ASCII case, so `conn` and `CONN` were cached apart and
  `invalidate('conn')` left `CONN`'s old value in place. It now forgets every spelling that differs
  only in ASCII case. At most eight spellings of one name are kept, the oldest forgotten first,
  so lookups can't cache one template once per spelling.
- **A superseded ephemeral key is retired when its retention runs out.** Retirement ran only inside
  a rotation, and the rotation after a key's supersession could miss its retention by milliseconds,
  so with the defaults a key could stay decryptable, and its native session open, for 48 hours
  instead of 24. With scheduled rotation disabled it was never retired. Now a timer retires it on
  time, whether a rotation or your own `KeyRing.add` superseded it. The `max_wrapped_sessions`
  sizing rule, which was one short, is corrected.
- **On Windows, a held-up trusted-file open no longer stalls the process.** Any account that may
  read a trusted file can take an opportunistic lock on it, and the open then waited up to five
  seconds on the JavaScript thread, on every lookup. `readTrustedFile` and `readTrustedFileWith`
  now open on a worker thread, and a path whose open timed out is refused with `EBUSY` for 30
  seconds without waiting again. Only one open of a path runs at a time: lookups that arrive while
  it's in flight wait for it and are refused at once if it timed out, and at most two opens across all paths hold a
  thread-pool thread, so an oplocked file can't stall DNS, file or crypto work.
  `readTrustedFileSync` still opens on the calling thread. Limit who may read a trusted file's
  folder to the service and its deployers.
- **On Windows, nothing on a trusted file's path is followed before it's checked.** The file was
  opened, following any link, before its folders were checked, so a link on the path to
  `\\host\share` made the service authenticate to that server even though the read was then
  refused. Now every folder is checked from the drive's root down first, the file is opened with a
  link in its last component opened as the link and refused (as is a pipe or a device), and a pipe
  reached anyway can only identify the process. A trusted file that is any reparse point,
  including a deduplicated or cloud-placeholder file, is now refused, as its folders already were.
  A path's form is checked before short names are expanded, so a UNC path is refused without being
  contacted; a missing folder on the path ends the read with `ENOENT` before anything is opened; and
  the JSON secrets file cache, the file-per-secret cache and the Vault CA directory check the path
  with the new `verifyTrustedLocationSync` before Node's `fs` touches it.
- **The Linux native loader refuses a bare-name `LD_AUDIT` entry.** An audit module named without
  a path was found by the linker's own search and never checked: unlike a preloaded object, it lives
  in a namespace the post-load check can't see. Such an entry is now refused with `UntrustedError`;
  name the module by its full path, which is checked as before.
- **Trusted files aren't read from FUSE that an ordinary user mounted.** A FUSE daemon answers
  every check, so one an account ran over its own folder on the path could report attacker-written
  files as root's. On Linux, a file or folder on FUSE is now refused with `KeyFileError` `EPERM`
  unless its mount's `user_id`, in `/proc/self/mountinfo`, is 0. Root's FUSE, such as a rootless
  container's own filesystems, is still accepted. A host-shared virtiofs folder is refused with a
  message of its own.
- **macOS: trusted files aren't read from a volume an ordinary user mounted.** Any account can
  attach a disk image over a folder it owns with `hdiutil attach -owners on`. The image is local,
  keeps owners, and holds whatever owners and modes its maker gave it, so it passed every check. A
  volume whose owner (`statfs`'s `f_owner`) isn't root is now refused with `EPERM`. This also
  covers macFUSE and FSKit volumes. The add-on reports the owner, so rebuild it.
- **The filesystem checks cover the folders a symbolic link leads away from.** Before, only the
  resolved file's folders were checked. A trusted link on a user's FUSE mount (or a network share)
  could point at another trusted file, and the read went through, letting the user pick which
  trusted file was read, such as a stale backup. Every folder the path passes through is now
  checked, on Linux and macOS.
- **`PipelineDataProtector.keyBase64` is removed; `writeDek` is the only way the DEK leaves.**
  `keyBase64` returned the protector's own buffer, so a caller who zeroed it zeroed every later
  call's answer. A caller who kept it held the live DEK until close. And the delivery how-to didn't
  name it as a way out. Write the DEK to the tool's standard input with `writeDek`.
- **The DEK delivery how-to starts its tools by full path.** On a Windows runner, a bare `hkdfguard`
  or `ssh` is looked for in the working directory, the checkout, before `PATH`. A file planted
  there would have been handed the DEK. The sample `runWithDek` now refuses a bare name.
- **The README states the release gate as it is set.** Releases deploy only from `main`, through
  one required reviewer who also starts releases. Self-review isn't prevented, and an administrator
  can turn the rules off.
- **The package-manager version query ignores the service account's own files.** `rpm` and
  `dpkg-query` run from `/`, with `HOME=/nonexistent`. With `HOME` unset, `rpm` read
  `~/.rpmmacros` relative to the working directory, so whoever could write there could point it
  at a fake database and defeat the minimum-version check.
- **Trusted files aren't read from 9P, VirtualBox shared folders or kAFS.** These hold files whose
  write access the host or server decides, not the owner, mode and ACL the checks read. WSL2's
  `/mnt/c` is 9P. They join NFS, SMB and the others already refused.
- **Nor are they read from cluster filesystems, disks several machines share, or VMware and Parallels
  shared folders.** These are CephFS, Lustre, GPFS, BeeGFS, OCFS2, GFS2, OrangeFS, PanFS, StorNext, ACFS,
  Ibrix, vmhgfs and prl_fs. Root on another machine, or the virtual machine's host, can write there,
  which the checks can't see. The other language bindings refuse the same types. **This breaks an
  application that reads secret or certificate files from one of them**, such as a CephFS volume in
  Kubernetes: it now gets a `KeyFileError` with code `EACCES`. Move the files to a local filesystem.
- **Options with an unknown name are refused, not dropped.** A typo left a safe default in place
  of what was meant, with no error. `"EphemeralKeysStorage": "Native"` kept DEKs in process memory.
  A certificate's `Thumbprint` or `Issuer`, spelt as configuration spells them but given in code,
  loaded with no pin. A misspelt `serverCertificateFile` trusted Node's whole store. Unknown names
  are now refused, with the name meant, in `keyRingOptionsFromJson` (the section and each key
  file), `KeyRingOptions`, `KeyRingConfig`, `CertificateOptions` given in code, `VaultClientOptions`
  and its `retry`, `VaultTlsOptions`, the Vault cache's and pipeline writer's options,
  `KeyFileTrustOptions` and `ProtectedCacheValueProviderOptions`. **This breaks a caller passing
  extra members**, and an `appsettings.json` `HkdfGuard` section holding fields this port doesn't
  read (the .NET port reads the same fields).
- **Configuration names fold ASCII case only.** `keyRingOptionsFromJson` and the certificate
  options reader folded names with full Unicode lower-casing, so `"\u212AeyFiles"` (a Kelvin sign,
  which renders as "KeyFiles") stood for `KeyFiles`, and the first of two case variants won. .NET
  reads neither that way. Only A-Z now fold, and two members of one object whose names differ only
  in case are refused, in the sections themselves too.
- **Switches take only `true` or `false`.** A `'false'` or `0` from an environment variable is
  truthy, so `enableSensitiveLogging = 'false'` turned sensitive logging on, and
  `disableEphemeralKeyRotation: 'false'` turned rotation off. The telemetry setter throws
  `TypeError`; `KeyRingConfig.disableEphemeralKeyRotation`,
  `KeyRingOptions.DisableEphemeralKeyRotation` and `allowStringValues` refuse anything but a
  boolean. The JSON readers still take `"true"` and `"false"`.
- **Options are read from their own members only.** An option the caller never set was read from
  `Object.prototype` when another bug in the application had polluted it: `followRedirects`,
  `allowUnencryptedHttp`, `tls.insecureSkipVerify`, `KeyFileTrust`'s lists,
  `allowUnprotectedPrivateKey` and the switches above. The option types listed above now copy the
  caller's own members to an object without a prototype, and take only a plain object, since a
  class instance's getters are on its prototype. `VaultClient.options` has no prototype. The Vault
  secret cache and pipeline writer now connect with that copy too: they checked it, but then read
  `tls` and `agent` from the caller's object, so a polluted `tls` could still turn off certificate
  verification. The Google Secret Manager pipeline writer's options are read this way too, and an
  unknown member of them is refused.
- **An invalid Vault address that holds an `@` is never quoted.** For `https://admin:S3cr#tpw@vault`
  the error showed `https://admin:S3cr`, the start of the password. It now shows nothing of it.
- **A JSON integer is digits only.** `keyRingOptionsFromJson` took `1e3`, `1.0` and `" 60"` as
  integers, where .NET refuses them.
- **A Vault token source that finishes late leaves no token behind.** The pipeline writer gave the
  source the buffer it zeroed once the call was done. A source that ignored its signal and wrote
  after the timeout put the token in a buffer nobody would zero. The source now writes into a
  buffer of the integration's own, zeroed again whenever the source finishes. A source should still
  stop writing once its signal is aborted.
- **`VaultClient.close()` stops a request's retries.** A request failing over when the client was
  closed went on retrying: it opened new connections through the destroyed agents and sent the
  token again. It now rejects with `ClosedError` before another attempt, and a wait between
  attempts ends at once.
- **GCP's deprecated key and token reads aren't replayed.** `gcp/key/<roleset>` and
  `gcp/token/<roleset>` each issue a service-account key or token, but weren't recognised, so a
  lost answer was retried and left one nobody holds. Any read whose second-to-last segment is `key`
  or `token` is now treated as issuing: retried only when Vault provably didn't act on it. This
  also gives up retries on a few plain reads, such as `auth/token/lookup-self`.
- **Request bodies given as strings don't pass through Node's shared buffer pool.**
  `VaultClient.writeFromStream`'s string chunks, and the strings written into a request body, were
  copied with `Buffer.from`, which puts one under 4 KiB in a pool that's never zeroed. They're now
  encoded straight into the zeroed body buffer.
- **A protector doesn't expose its ring.** A `DataProtector` from `createProtector` kept its ring,
  name and AAD in ordinary properties, so code handed one purpose's protector could make any other
  purpose's, or change its AAD. They're now private (`#`) fields, as is a ring's rotation.
- **The pipeline writer checks every link a trusted link leads through.** A link above the output
  folder owned by this account or root was resolved with `realpath`, which also followed any link
  inside its target, another account's included. Links are now followed one at a time, each held
  to the ownership rule, and at most 40 of them.
- **A BER string's empty constructed segments count against its limit.** Only primitive segments
  were counted, so a file of nested empty constructed strings cost work bounded only by its size.
- **The version scripts refuse a version npm would.** `release-tag.sh` and `set-version.mjs` took
  `01.2.3` or `1.0.0-rc.01`, which npm refuses at publish.
- **Windows: a short name in a trusted path is expanded only after its folders pass.** A path
  holding `~` (an 8.3 short name) was expanded with `GetLongPathNameW` before the folder walk, and
  that call reads every folder, following a directory link or junction an account had made on the
  path, to `\\server\share` say, so the service authenticated to that server before the path was
  refused. The folders as given are now walked first; the expanded path is walked again as before.
- **Windows: an oplocked trusted file can't hold libuv's thread pool, from any Worker.** Async
  opens ran on libuv's pool, capped at two by state each Worker, and each installed copy of the
  package, kept for itself, so a few held-up files could still take every pool thread (`dns.lookup`,
  async `fs`, crypto and zlib) for five seconds at a time. The securefile add-on now makes every
  async open on two threads of its own, shared by the whole process, with the per-path queue and
  the 30-second refusal of a timed-out path beside them. Rebuild the add-on.
- **A PKCS#12 key bag with malformed attributes leaves no key behind.** A key bag's attributes were
  read after its key was decrypted (or copied, for a plain bag), so one that failed to parse left
  the plaintext key unwiped. They're now read first.
- **A refused protected-secret path or name isn't quoted.** `NativeSecretSource` quoted a path
  that wasn't fully qualified, so a map from names to the secrets themselves put a secret in the
  error. It now gives the value's type and length.
- **The Vault client no longer replays a write that may have been made.** The default retry policy
  retried every request, as vault-client-go does, so a write whose answer was lost was sent again:
  `auth.tokenCreate` could make three tokens, and a lost unwrap's replay failed as if the wrapping
  token had been stolen. A write (PUT, POST, DELETE) is now retried only when the connection was
  never made or Vault answered 412 or 429, and `sys/wrapping/unwrap` is never retried. Reads
  are retried as before. `RetryPolicy` takes a third argument, the attempt's `method`, `path` and
  `mayHaveReachedVault`; a policy of your own that calls `defaultRetryPolicy` should pass it along,
  since without it every request is treated as a write.
- **A Vault error's body stays out of logs.** `VaultResponseError.rawResponseBytes` was an
  ordinary property, so `JSON.stringify(error)`, or a logger writing out an error's properties,
  wrote the response body: a KV v2 secret's custom metadata, or anything in a proxy's page. It's
  now not enumerable, holds at most the body's first 64 KiB, and the new `toJSON()` writes the
  status, method, URL and errors (as the message quotes them), never the body.
- **A Vault client's options can't be changed after it's created.** `rateLimiter`,
  `followRedirects` and `allowUnencryptedHttp` were read from the caller's object on every request,
  so code that could reach it could turn redirects on and send the token elsewhere. The client now
  copies its options once, and `client.options` is that frozen copy.
- **Read-your-writes echoes only a replication state from Vault's own answer.** Any response's
  `X-Vault-Index`, including an error's, a redirect target's, or one that wasn't a state at all,
  was stored and sent with every later request; a far-future one made every request fail with 412.
  Now only a 2xx answer from the configured address is recorded, only if it parses as a state, and
  a request still answered 412 after its retries drops the states.
- **Reading a PKCS#12 file can't stall the process.** Key derivation is JavaScript on the event
  loop, and its budget counted iterations, not hash blocks: a crafted file could block for about
  30 s. Each derivation (and the MAC's) is now 1,000 to 600,000 iterations, and a file's are capped
  at 2,400,000 hash blocks in all. A count under 1,000 - `openssl pkcs12 -nomaciter` or `-noiter` -
  is refused as unsupported; export the file again with the tool's defaults.
- **A DER element count is capped.** A container holding millions of two-byte elements built them
  all before any MAC was checked (564 MiB for a 4 MiB file). A container may hold at most 4,096.
- **Subject matching folds ASCII case only.** A certificate whose CN was `apı.example.com` (a
  dotless ı) matched `CN=api.example.com`. Non-ASCII letters now never match ASCII ones, a name
  that isn't valid UTF-8 matches nothing, and an out-of-range UniversalString is a `DerError`.
- **A Linux provider key file holds only a provider's keys.** The check refused four PEM labels
  OpenSSL would read into the process; it now accepts only `TSS2 PRIVATE KEY` and
  `PKCS#11 PROVIDER URI` blocks.
- **A Windows store key signs only with the padding its algorithm takes.** Before an RSA signature
  or decryption, the add-on checks the key's `AlgorithmGroup` is RSA, and before an ECDSA one that
  it isn't, so a key whose type was mis-derived is never asked to sign with no padding.
- **A wrong `kvVersion` no longer reads as a missing secret.** A 404 counted as "nothing there"
  unless its JSON named an error, so a KV version 2 mount read at a version 1 path (Vault answers
  with only a warning), or a gateway's `{"message":"no route"}`, made the Vault cache and pipeline
  report the secret missing. Only Vault's own two answers for "nothing there" count now.
- **`VAULT_SKIP_VERIFY` from the environment needs an opt-in.** `fromEnvironment` refuses
  `VAULT_SKIP_VERIFY=true` unless its new third argument is `{ allowInsecureFromEnvironment: true }`.
- **Vault redirects go only to known hosts.** With `followRedirects`, a redirect is followed only to
  the address's own host and port, or a host the new `redirectHosts` option names.
- **The Vault retry count is bounded.** `retryMax` (and `VAULT_MAX_RETRIES`) must be a whole number
  up to 100: a `NaN` or huge value with no request timeout retried forever.
- **Vault argument errors don't quote the path**, which may hold a credential, and
  `StaticVaultToken.protect` refuses a token over 2,048 characters, as every request already did.
- **The Vault client generator writes a property named `constructor` only when it is set.**
- **A key version must be a 32-bit integer.** `PipelineDataProtector` and
  `DefaultFormatProvider.format` refused nothing, so a version of 2³¹, 1.5 or `NaN` produced values
  no reader accepts - after the DEK was delivered.
- **A tracer can't change what an operation returns.** A tracer wrapper that dropped the callback's
  result made `encrypt` and `decrypt` return `undefined`; one that never called it skipped them.
- **Another spelling of a key file is the same key file.** The one-algorithm-per-key-file check
  compared paths as given; it now normalises them, and a Windows device path (`\\?\`, `\\.\`) is
  refused. A `keyFiles` version must be spelt as a whole number: `""`, `"0x10"` and `"1e2"` were read
  as 0, 16 and 100.
- **`decrypt` zeroes its result on every failure**, in the managed and native providers, as
  `CryptoProvider` says; the native provider also refuses a plaintext that overlaps its value
  buffer. `ProtectedCache` zeroes the plaintext when the name isn't a string.
- **The pipeline writes only into a folder no group can write, under folders that are too.** The
  folders above are walked from the root down without following links: a symbolic link among them
  must belong to root or the writing account, which another account's, planted under `/tmp` say,
  could re-point after the check; and the folders a link leads to are checked as well. A missing
  folder is created only once the one above it has passed.
- **Windows: the pipeline writers check who can change the output folder.** They looked only for a
  symbolic link there. They now also read the owner and access control list of the folder and of every
  folder above it, as they already checked owners and modes on Linux and macOS, and refuse, with
  `InvalidArgumentError`, one that anyone but the account writing and administrators could change, or
  swap for another, and any path through a link or junction. That includes most folders made directly
  under a drive's root, and a folder whose permissions let anyone else change only the files created
  in it. The check needs the `@runsecure/hkdfguard-securefile` add-on built by this version. See
  [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets).
- **Google Secret Manager payloads must carry their CRC32C.** A payload without one was taken
  unchecked; it is now refused. A version added by a client that sent no checksum must be added again.
- **`FilePerSecretCache` matches names ignoring ASCII case on every platform**, as values are bound
  and as .NET does: `DB-PASSWORD` finds the file `db-password` on Linux too. Every spelling shares one
  cached value.
- **`COM0`, `LPT0` and the superscript `COM¹`-`LPT³` are refused** as `FilePerSecretCache` names.
- **The add-ons check the type of every handle they are given** (N-API type tags), so another
  add-on's external, or one of another kind, is refused instead of being cast.
- **The native library refuses a `SharedArrayBuffer` view**, which another thread could change
  during the call.
- **Hardened builds.** All three add-ons build with `-Wformat -Wformat-security`, branch protection
  on Linux arm64, and `/Qspectre`, `/sdl` and (x64) `/CETCOMPAT` on Windows; `_FORTIFY_SOURCE` is
  set in the source, so a distribution's level 3 is kept and macOS gets it too.
- **macOS: a volume mounted with ownership ignored is never trusted**, since every file on it reads
  as the caller's own. Windows: more class-wide principals (All Services, Local Service, Network
  Service, Remote Desktop Users, Power Users, NTLM, SChannel and Digest Authentication, Terminal
  Server User, Other Organization) are refused as a `KeyFileTrust`.
- **Test-host provisioning checks the TPM key folder.** The Linux script refuses a `${KEY_DIR}` that
  isn't root's alone or is a link, refuses a key file that is a link, uses `chgrp -h`, and on
  `--remove` checks the packages and folders before deleting anything.
- **A tracer that calls back late can't run an operation twice.** If `startActiveSpan` returned
  without calling its callback, the operation ran untraced, and ran again when the tracer called
  back, so a late `decrypt` could write into a buffer the caller had already wiped. A late callback
  now only ends its span.
- **Missing means the store said so.** The Azure Key Vault pipeline writer reports a secret
  missing only on Key Vault's own `SecretNotFound`, as the cache does; any other 404, from a proxy
  or a wrong URL, is a `RestError`. The AWS Secrets Manager cache refuses a call whose retry ended
  in `ResourceNotFoundException` after an earlier attempt's value was captured, rather than caching
  that value unchecked.
- **Vault custom headers named like `constructor` or `toString` are sent as given**, not merged
  with what a plain object inherits.
- **Windows: Service asserted identity (S-1-18-2) and Creator Group (S-1-3-1)** are refused as a
  `KeyFileTrust`. The ACL readers in the native library and in securefile's add-on refuse an access
  control entry too short for what its type holds, instead of reading past it.

### Telemetry and logging

- The managed provider's source is `HkdfGuard.CryptoProvider.Managed` (was
  `HkdfGuard.CryptoProvider.AesGcm256`), with spans `hkdfguard.crypto_provider_managed.encrypt`
  and `.decrypt` (were `hkdfguard.crypto_provider_aes_gcm256.*`). The `HkdfGuard.KeyWrapping.V1`
  source and the `background_refresh` span are gone. Update any
  dashboards or filters that name them.
- The Vault client's log events have .NET's names and ids: event 1 is `Retrying` (was
  `VaultRequestRetried`) and event 2 `FollowingRedirect` (was `VaultRedirectFollowed`).
  `VaultReplicationStatesDropped` is event 4 (was 3, which .NET uses for a skipped certificate check).
- Each key's encrypt and decrypt carry an `hkdfguard.algorithm` attribute. Ephemeral rotation
  carries `hkdfguard.trigger` (`schedule` or `limit`).
- Log event 14 is `EphemeralKeyRotationStarted`. `NativeCryptoProvider` logs events 15-19: key
  access suspended, key access resumed, encryption limit reached, DEK past
  `encrypt_max_age_seconds`, and DEK past `max_age_seconds`. Give `NativeCryptoProviderFactory` a
  logger to receive them. The refresh-loop events and the key file age events 11 and 12 are gone.
- The native library writes session refreshes, suspensions and budget warnings to its own audit
  log.

- **Failures don't name secrets while sensitive logging is off.** A failed cache, configuration or
  pipeline operation is logged, and recorded on its span, with each name it could quote replaced by
  `[redacted]`: the name looked up, a remote secret's name and key, a template's items, a member of a
  JSON secrets file. URL and JSON spellings of a name are replaced too. The logged error is a copy
  with the same name, message, stack and code; the error thrown is unchanged. As in the Go port.
  `ComponentTelemetry.loggedError` and `loggedNames` do the same for a cache of your own.
- **`VaultClient` logs paths only while sensitive logging is on.** A KV path ends in the secret's name,
  and events 1 (`Retrying`), 2 (`FollowingRedirect`) and 4 (`VaultReplicationStatesDropped`) logged it.
  With sensitive logging off they show `[redacted]` in its place, and a redirect's scheme, host and port
  alone.
- **A mismatched answer isn't quoted.** When AWS, Azure or Google answers for another secret, the
  error says so without the name the store sent.
- **Every decrypt is counted.** `ProtectedCache`, `ReadOnlyProtectedCache` and every remote cache add
  each `decrypt` to `hkdfguard.cache.operations`, with the operation `hkdfguard.cache.decrypt` and the
  result `success`, `not_found` or `error`. A stored value that fails to decrypt is also logged as
  event 2, `OperationFailed`. Dashboards that sum this metric without filtering by
  `hkdfguard.operation.name` will rise. As in the Go port.
- **A `CacheSource`'s fetches are recorded.** Each fetch by a `ProtectedCache` with a `source`, or by a
  `ReadOnlyProtectedCache`, is now an `hkdfguard.cache.populate` span and is counted in
  `hkdfguard.cache.operations` as `success`, `not_found` or `error`, as a remote cache's already was.
  A failed fetch is logged as event 2, `OperationFailed`, once and with the name redacted; with
  sensitive logging on, a fetch that returned is logged as event 1. As in the Go port.
- **"Completed" is logged only once it is true.** Event 1, `SensitiveOperationLogged`, was written
  before the operation ran, so a failed one had it too. It now follows a value stored, or a fetch or
  file read that returned, and never a failure.

### Vault answers

- **A 200 without Vault's data is an error.** `HashiCorpVaultSecretCache` and
  `HashiCorpVaultSecretPipelineWriter` read such a body (`{}`, `{"data":null}`, a proxy's own JSON) as a
  missing secret, so a `ProtectedCacheCollection` could answer with a later source's value. They now
  reject with `InvalidSecretDataError` unless it has a `data` object, holding a `metadata` object for KV
  version 2. A deleted version is still missing. `SecretJsonBody.captureKeys` and `captureKeysAsync`
  take the object to require as an optional last argument.

### Vault tokens

- **A `StaticVaultToken` outlives key rotation.** Its protected form was encrypted once, so with
  ephemeral keys it stopped decrypting when its key retired (about 48 hours with the defaults) and
  every Vault request then failed. `HashiCorpVaultSecretCache` now has it encrypted again under each
  new key. A `VaultClient` has no ring, so give the ring to `StaticVaultToken.protect(protector, token,
  keyRing)` or `VaultClientOptions.fromEnvironment(protector, env, { keyRing })`, or call
  `keepCurrent(protector, keyRing)` on a login's token.
- **A token lookup no longer returns the token.** `auth/token/lookup` and `lookup-self` answer with the
  token as `data.id`; `VaultClient` overwrites it with `*` before reading the response, and does the
  same in any other response whose `data.id` is the token sent or the client's own. `readRaw` still
  returns the body as Vault sent it.

### Upgrading from 0.9.2

1. Install the native library 0.9.4 on every host, and re-wrap every key file (`hkdfguard wrap`)
   into a folder beneath a key file root.
2. Replace `@runsecure/hkdfguard-keywrapping-native-v1` with `@runsecure/hkdfguard-native` (and
   `-native-interop` if you call `hardenProcess` or `allowMacUserInstall`), and
   `@runsecure/hkdfguard-cryptoprovider-aesgcm256` with `-cryptoprovider-managed`.
3. In `buildKeyRing`, drop `keyWrapper`, `keyRefreshInterval`, `refreshFailurePolicy` and
   `keyFileMaxAgeDays`; pass `serviceName` and `cryptoProviderFactory: new NativeCryptoProviderFactory()`.
4. In the pipeline, replace `AesGcmPipelineDataProtector` with `PipelineDataProtector`, and emit
   the host's `KeyFiles` entry with the algorithm (see [Deliver a DEK](how-to/deliver-a-dek.md)).
5. If you used a cloud KMS key wrapper, deliver the DEK to the host's `hkdfguard wrap` instead.
6. In a `ResolvingProtectedCacheCollection`, add each source whose values are templates with
   `addTemplateSource` instead of `add`. A source added with `add` now returns its values as stored.
7. If a Vault client's `retry.checkRetry` calls `defaultRetryPolicy`, pass it the third argument
   (the attempt) as well. Without it, every request is treated as a write, which is retried only
   when Vault provably didn't act on it.
8. If you rely on `VAULT_SKIP_VERIFY` from the environment, pass
   `{ allowInsecureFromEnvironment: true }` to `fromEnvironment`; if you follow Vault redirects to
   other nodes, or to another port of the address's host, list them in `redirectHosts`. Set
   `minVersion: 'TLSv1.2'` on any `https.Agent` you pass a Vault client as `agent`.
9. Re-export any PKCS#12 file made with fewer than 1,000 iterations, and re-add any Google Secret
   Manager version that comes back without a CRC32C.
10. Move a token PIN out of any `pkcs11:` `KeyUri` (`pin-value`) into a file named with
    `pin-source=file:...`, remove any member a configuration file names twice in one object, and
    choose a `KeyFileTrust` other than the principals newly refused on Windows.
