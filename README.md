# hkdfguard-node
HkdfGuard data and secrets protection for Node.js

The Node.js port of HkdfGuard, written in TypeScript: encrypting data at rest, and secrets held in
memory, under keys a native, platform-backed library protects - TPM2 on Linux, the Secure Enclave
on macOS, the Platform Crypto Provider (TPM) on Windows. Application code works against a key ring
to encrypt and decrypt, with versioned keys, AES-256-GCM or ChaCha20-Poly1305, and purpose-scoped
additional authenticated data (AAD). Span, metric and attribute names, error semantics, ciphertext
layout and the `enc::v<version>::<base64>` format are identical to the .NET, Java, Python and Go
ports, so values written by one port are read by the others.

**Documentation:** start with [Getting started](docs/getting-started.md), which takes one Linux
host, Windows PC or Apple-silicon Mac from nothing to a TPM- or Secure-Enclave-protected key file.
[Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md) is the production path.
Key setup - installing the native package and provisioning, wrapping and retiring KEKs with the
`hkdfguard` tool - is in the [CLI reference](docs/reference/cli.md). What changed in this release
is in the [release notes](docs/release-notes.md). The [docs index](docs/README.md) lists every page.

## Key concepts

- **On a host, the DEK never enters this process.** A data encryption key (DEK) lives in a key
  file, wrapped under a key encryption key (KEK) that the native HkdfGuard library holds for a
  service. The library opens the key file, reveals the DEK into its own protected memory, and does
  every encrypt and decrypt there (`NativeCryptoProvider`, from `@runsecure/hkdfguard-native`).
  Node hands it the key file's path, the plaintext and the value, never sees the DEK, and never
  opens a key file itself: no package that handles key file paths imports `fs`, and a test checks
  it. A DEK is in JavaScript memory in only two places: a deployment pipeline, which generates it
  (`PipelineDataProtector`), and a managed ephemeral key (below). No public API accepts a DEK from
  outside; the test-only hooks shipped in `dist` are no barrier against code already running in the
  process.
- **Identified by service name, not a shared master key.** A KEK is identified to the native
  library by a service name - not by any secret this library holds itself. `buildKeyRing` takes it
  as `serviceName`, and requires it whenever the ring has a key file or a native ephemeral key.
- **The native library runs each key's session, under the machine's policy.** A key file's DEK
  stays in a native session between calls. A background thread re-reads the key file and reveals
  the DEK again every `refresh_seconds` (60 by default), so a revoked KEK, a removed key file or a
  tightened policy stops a running process within a few intervals: after `max_refresh_failures`
  (3) failed refreshes in a row the library wipes the key, and every encrypt and decrypt throws
  `KeyAccessSuspendedError` until a refresh succeeds, with no restart. An idle session is wiped
  after `idle_seconds` (900) and reopened by the next call. These settings, and fail-open, are in
  the native policy's `[session]` table, owned by an administrator; application code can't change
  or weaken them. The library writes an audit event for each suspension, resumption and failed
  refresh. `buildKeyRing` opens every key file's session with a throwaway encrypt, so a missing,
  untrusted or unusable key file fails at startup, not at the first encrypt.
- **One DEK, one algorithm.** Each key is AES-256-GCM (the default) or ChaCha20-Poly1305, fixed
  when the ring is built: `algorithm` sets the ring's default, and each key file or ephemeral key
  can name its own. Values are `enc::v{version}::{base64}` either way, and nothing in a value says
  which algorithm made it: the key version decides. A key file records no algorithm either, so
  **every consumer of a key file configures the algorithm that came with it** (the pipeline
  delivers the two together - see [Deliver a DEK](docs/how-to/deliver-a-dek.md)). A key configured
  with the wrong algorithm never yields wrong plaintext: every value fails with an
  `AuthenticationFailedError` that names the key version and the algorithm configured. Opening one
  key file under both algorithms in one process is refused (`ERR_HKDFGUARD_ALGORITHM_CONFLICT`).
  ChaCha20-Poly1305 is keyed by a key derived from the DEK exactly as the native library derives
  it, so a value the pipeline writes decrypts on the host, and in every port.
- **Versioned keys in a `KeyRing`.** A ring tracks any number of keys by an integer version. The
  highest version becomes the ring's current version, which every encrypt uses. **Every registered
  version is trusted for every purpose**: a ring decrypts a value under any version it holds, so
  remove a version once nothing written under it is still needed.
- **Three kinds of key, two lifetimes.**
  - *Key files* exist so the application can **decrypt** what its pipeline wrote. Each deployment
    gets a fresh random DEK: the pipeline generates it, protects that deployment's configuration
    with it, and delivers it to the host, where `hkdfguard wrap` turns it into a key file. Nothing
    is carried forward from a previous deployment, so how often keys rotate is set by how often you
    deploy. How old a DEK may get is the native policy's `[payloads]` limits (see
    [Key rotation](#key-rotation)).
  - *Ephemeral keys* (`ephemeralKeys`, registered at a version above every key file) are what the
    running process **encrypts** with - caches and other in-process protected values. One is
    generated at startup and is gone at the next restart, deliberately, and so is everything
    encrypted under it. **Never persist runtime ciphertext**: after a restart nothing can decrypt
    it. An ephemeral key is one of two kinds, chosen for the whole ring with `ephemeralKeyStorage`:
    - *Managed* (`'Managed'`, the default): a random DEK in this process's memory, with no KEK. It
      works where no native library is installed (`ManagedCryptoProviderFactory`). Unlike a key
      file's DEK, **it is protected only by the process's memory**.
    - *Native* (`'Native'`): the native library generates the DEK, wraps it under the service's
      KEK, and runs a session for it exactly as for a key file. The ring holds only the wrapped
      payload, in memory, and the DEK never reaches JavaScript. Closing the key (when retention
      retires it, or the ring is closed) releases its native session at once. **A copy of the
      payload, from a memory dump say, still opens for as long as the KEK exists**; a service
      whose keys must not outlive the process at all should use a KEK from the native library's
      ephemeral provider.
- **Purpose-scoped protectors.** `ring.createProtector(name)` binds the purpose to every operation
  as AAD, so a value protected for one purpose can never be decrypted under another, even with the
  same key.
- **Built-in telemetry.** The key ring, data protectors, managed crypto provider, protected cache
  and encrypted configuration emit OpenTelemetry spans and metrics through `@opentelemetry/api`,
  with an opt-in sensitive-logging mode that records operation metadata, never key, plaintext or
  ciphertext bytes. The managed provider's source is `HkdfGuard.CryptoProvider.Managed`, with spans
  `hkdfguard.crypto_provider_managed.encrypt` and `.decrypt`.

## Encryption budget

With random 96-bit nonces, NIST SP 800-38D caps one AES-GCM key at 2^32 encryptions, past which a
repeated nonce - which breaks both confidentiality and integrity for everything under that key -
is no longer negligible; the same nonce rule applies to ChaCha20-Poly1305. Decryption never
consumes any of it. Every key counts its own encryptions and refuses to encrypt - decryption keeps
working - past 2^31 (`MAX_ENCRYPTIONS_PER_KEY`), with `EncryptionLimitReachedError`. A managed key
counts in `EncryptionBudget` and warns at 2^28; a native key is counted by the library, which
writes audit event 1011 at 2^28.

**The count is kept per process, by design.** It is exact for an ephemeral key, which only one
process ever holds, and when the current ephemeral key reaches its limit the ring rotates early.
Key files carry what the deployment pipeline encrypted and are meant to be decrypted at runtime;
every process that loads one starts a fresh count for it. **For encrypt operations, add an
ephemeral key** (`ephemeralKeys: [2]` beside `keyFiles: { 1: ... }`) so new values are encrypted
under it. If an application does encrypt values that must outlive the process under a key file,
bound that key's use by deploying a new key file at a higher version regularly, and set the native
policy's `encrypt_max_age_seconds` to enforce it.

## Key rotation

| Key | Rotated when | How |
|---|---|---|
| DEKs in key files | Every release | The release pipeline generates a fresh DEK, encrypts that release's configuration under it, and delivers it to the host, which wraps it into a new key file deployed at a new version. |
| Ephemeral keys | Every 24 hours by default, on every restart, and early when the current one can no longer encrypt | The ring generates a new one and adds it as the next version, so every later encrypt uses it. |

A rotation keeps the key it replaced for a **retention** period (24 hours by default), so values
encrypted just before it still decrypt. When the retention runs out the key is retired, closing it,
and anything still encrypted under it fails with `KeyNotFoundError`. That happens on time, whether
or not a rotation comes then. Set
`ephemeralKeyRotationHours` (1-596; the JSON `EphemeralKeyRotationHours`),
`ephemeralKeyRetentionMinutes` (the JSON `EphemeralKeyRetentionHours`) or
`disableEphemeralKeyRotation`. Key files are never retired, and a ring of key files only never
rotates.

**Early rotation.** When an encrypt under the current version fails with
`EncryptionLimitReachedError` and that version is an ephemeral key - its budget is spent, or a
native key has reached the policy's `encrypt_max_age_seconds` - the ring starts a rotation in the
background. The failing call still throws; a caller that retries after a short delay finds the new
key current. Early rotations start at most once a minute, and happen even with
`disableEphemeralKeyRotation`.

`ProtectedCache` re-encrypts every value under the new key each time the ring rotates, while the
old key still decrypts, so values outlive the retirement of the key they were stored under. The
ring tells it through `KeyRing.addRotationCallback`. The remote secret caches fetch a secret again
once its key is retired.

**How old a DEK may get is the native policy's.** Every wrapped DEK records, authenticated, when it
was created. The policy's `[payloads]` table limits its age, for key files and native ephemeral
keys alike:

```toml
[payloads]
encrypt_max_age_seconds = 7776000    # 90 days: past it, encrypt throws EncryptionLimitReachedError; decrypt still works
max_age_seconds = 63072000           # 2 years: past it, the key can't be used at all
```

Neither is set by default. Node has no age setting of its own: a key file's write time stopped
meaning its DEK's age once `hkdfguard rewrap` could rewrite a file without changing its DEK. When a
limit stops a key, `NativeCryptoProvider` logs it once per key (give `NativeCryptoProviderFactory`
a logger); the library writes audit event 2014.

What this means in practice:

- **Release regularly.** A DEK lives exactly as long as its release. If a release stays in
  production for a long time, schedule a redeployment to rotate its key.
- **Rotate by adding a version.** A key file replaced in place takes effect at the library's next
  refresh, and values the old DEK wrote then fail to decrypt. **Replace a version's key file only
  in the same deployment that replaces every value under that version.**
- **Set the rotation interval below `encrypt_max_age_seconds`** with native ephemeral keys, so
  early rotation stays the exception, and the retention below `max_age_seconds`. Managed ephemeral
  keys have no age limit; rotation bounds them.
- **Keep `max_wrapped_sessions` above the process's total.** Each native ephemeral key the rings
  in a process hold is one wrapped-key session, at most `retention / interval` (rounded up) `+ 2`
  per ring while a rotation creates its key (3 with the defaults), and the policy's `[session] max_wrapped_sessions` (16 by default) caps them. Past it, creating a key
  fails with a message naming `max_wrapped_sessions`. Key files have a limit of their own,
  `max_sessions` (8 by default), per process and caller identity.
- **Expect the cache to be empty after a restart.** Treat values cached under an ephemeral key as
  rebuildable.

## Packages

Each package is published separately. Implementations depend only on the abstractions, never on
each other, so the crypto provider and the cache can each be swapped for another implementation.
(`FilePerSecretCache` and `cache-jsonsecretsfile` use `securefile`, a helper that implements no
interface; the `pipeline-*` writers use `pipeline`, which uses `cache` only for
`FilePerSecretCache`'s file-name rule.)

| Package | Port of | What it is |
|---|---|---|
| `@runsecure/hkdfguard-diagnostics` | HkdfGuard.Diagnostics | OpenTelemetry names and helpers, sensitive-logging flags, logging (any console-shaped logger) |
| `@runsecure/hkdfguard-abstractions` | HkdfGuard.Abstractions | Interfaces (`CryptoProvider`, `CryptoProviderFactory`, `KeyRing`, `ProtectedCache`, `PipelineDataProtector`, `SecretPipelineWriter`, ...), `AeadAlgorithm`, `EphemeralKeyStorage`, shared rules and errors |
| `@runsecure/hkdfguard-native-interop` | HkdfGuard.Native.Interop | Loads the OS's native HkdfGuard library (TPM2, Secure Enclave, Platform Crypto Provider), with its load protections, and binds its C API: `HkdfGuardNative`, `Status`, `NativeCapabilities`, `hardenProcess`, `NativeSessionMemory`, `allowMacUserInstall` |
| `@runsecure/hkdfguard-native` | HkdfGuard.Native | `NativeCryptoProviderFactory` (key files and native ephemeral keys, the DEK held in the native library), `NativeCryptoProvider`, `NativeSecretSource` (passwords from `hkdfguard protect` files, Linux) and `NativeKeyError` |
| `@runsecure/hkdfguard-cryptoprovider-managed` | HkdfGuard.CryptoProvider.Managed | In-memory keys: `ManagedCryptoProviderFactory` for managed ephemeral keys, and the pipeline's `PipelineDataProtector` (whose `writeDek` writes its key to `hkdfguard wrap` or `seal-dek` from a buffer zeroed once written), each AES-256-GCM or ChaCha20-Poly1305 |
| `@runsecure/hkdfguard-cryptoprovider-pipelineagent` | (Node, Python and Go only) | `PipelineAgent`: a pipeline's secrets encrypted by the native `hkdfguard-pipeline` agent, so the DEK never enters Node. Linux only |
| `@runsecure/hkdfguard-dek` | HkdfGuard.DataEncryptionKey, HkdfGuard.Options | Key rings with rotation, data protectors, the stored format, `buildKeyRing`, and options read from an `appsettings.json` section |
| `@runsecure/hkdfguard-securefile` | HkdfGuard.SecureFile | `readTrustedFile`, `readTrustedFileSync` and `readTrustedFileWith`: the native library's location checks, for files that aren't key files (secret files, certificates), with a caller-chosen size limit, read at most one byte past it. On Linux and macOS each path's access control list is checked as well as its permission bits, through the package's own add-on |
| `@runsecure/hkdfguard-cache` | HkdfGuard.Cache | Protected caches, pull-through `CacheSource`s and collections; `FilePerSecretCache` over a trusted local folder of one already-encrypted file per secret; `RemoteSecretCache`, `SecretValueSink`, `SecretJsonBody` for caches over a secret store. Depends on `securefile` |
| `@runsecure/hkdfguard-cache-jsonsecretsfile` | HkdfGuard.Cache.JsonSecretsFile | `JsonSecretsFileReadOnlyCache` over one trusted JSON file holding every secret, as a pipeline's `writeJsonSecrets` writes it. Depends on `cache` and `securefile` |
| `@runsecure/hkdfguard-cache-awssecretsmanager` | HkdfGuard.Cache.AwsSecretsManager | `AwsSecretsManagerSecretCache` over AWS Secrets Manager, through the application's `SecretsManagerClient` |
| `@runsecure/hkdfguard-cache-azurekeyvault` | HkdfGuard.Cache.AzureKeyVault | `AzureKeyVaultSecretCache` over Azure Key Vault secrets, through `@azure/keyvault-secrets` |
| `@runsecure/hkdfguard-cache-googlesecretmanager` | HkdfGuard.Cache.GoogleSecretManager | `GoogleSecretManagerSecretCache` over Google Cloud Secret Manager, through a `SecretManagerServiceClient` |
| `@runsecure/hkdfguard-cache-hashicorpvault` | HkdfGuard.Cache.HashiCorpVault | `HashiCorpVaultSecretCache` over HashiCorp Vault's KV secrets engine, through Node's own HTTP client |
| `@runsecure/hkdfguard-integration-hashicorpvault` | HkdfGuard.Integration.HashiCorpVault | `VaultClient`, a vault-client-go port with tokens held only protected by the key ring; and what the Vault cache and pipeline writer share - `VaultTlsOptions`, the token sources, retries and address checks |
| `@runsecure/hkdfguard-pipeline` | HkdfGuard.Pipeline | `SecretPipelineWriter`, the shared base of the secret stores' pipeline writers: a fixed list of secret names (`name` or `name#key`) and a `PipelineDataProtector`; every value encrypted bound to its file name, and written as one file per secret (`FilePerSecretCache`'s layout) or one JSON file, or streamed to a remote command. See [Name the secrets](docs/how-to/deliver-a-dek.md#name-the-secrets) |
| `@runsecure/hkdfguard-pipeline-awssecretsmanager` | HkdfGuard.Pipeline.AwsSecretsManager | `AwsSecretsManagerSecretPipelineWriter` over AWS Secrets Manager |
| `@runsecure/hkdfguard-pipeline-azurekeyvault` | HkdfGuard.Pipeline.AzureKeyVault | `AzureKeyVaultSecretPipelineWriter` over one Azure Key Vault; any `TokenCredential` - Workload Identity on AKS |
| `@runsecure/hkdfguard-pipeline-googlesecretmanager` | HkdfGuard.Pipeline.GoogleSecretManager | `GoogleSecretManagerSecretPipelineWriter` over one Google Cloud project's Secret Manager, each payload checked against its CRC32C |
| `@runsecure/hkdfguard-pipeline-hashicorpvault` | HkdfGuard.Pipeline.HashiCorpVault | `HashiCorpVaultSecretPipelineWriter` over one HashiCorp Vault KV engine, version 1 or 2 |
| `@runsecure/hkdfguard-encryptedconfig` | HkdfGuard.EncryptedConfiguration | Reads pipeline-encrypted secrets from any configuration source (`envLookup`, `flattenJson`, `mapLookup`) |
| `@runsecure/hkdfguard-integration-configurationresolver` | HkdfGuard.Integration.ConfigurationResolver | Resolves `${name}` templates from the protected caches |
| `@runsecure/hkdfguard-options-certificate` | HkdfGuard.Options.Certificate | `CertificateOptions` (Windows store, macOS keychain, Linux OpenSSL provider, or a password-protected PKCS#12/PEM file) and `CertificateOptionsLoader`. Its own N-API add-on on Windows and macOS. Depends on `securefile` |

0.9.5 removed `@runsecure/hkdfguard-keywrapping-awskms`, `-azurekeyvault`, `-googlekms` and
`-hashicorpvault`, and renamed `@runsecure/hkdfguard-keywrapping-native-v1` to
`@runsecure/hkdfguard-native-interop` and `@runsecure/hkdfguard-cryptoprovider-aesgcm256` to
`@runsecure/hkdfguard-cryptoprovider-managed`. See the [release notes](docs/release-notes.md).

## Building a ring

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { buildKeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';

const ring = await buildKeyRing({
  serviceName: 'com.company.orders',                          // names the KEK to the native library
  cryptoProviderFactory: new NativeCryptoProviderFactory(),
  keyFiles: {
    1: '/etc/hkdfguard/keys/com.company.orders/v1.key',         // AES-256-GCM, the ring's default
    2: { path: '/etc/hkdfguard/keys/com.company.orders/v2.key', algorithm: AeadAlgorithm.ChaCha20Poly1305 },
  },
  ephemeralKeys: [100],                                       // what this process encrypts with
});
const protector = ring.createProtector('orders');
```

`buildKeyRing` opens each key file in the native library straight away, resolving relative paths
against the working directory, and refuses the same key file at two versions. On Linux, key files
must sit beneath a folder the native policy lists in `[key_files] roots` (by default
`/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`), and on macOS and Windows beneath its key file
roots; anywhere else fails with `KeyFileRefusedError` (`EACCES`, status -40, `FileOutsideRoots`).
`ephemeralKeyStorage: 'Native'` makes the ephemeral keys native. Where no native library is
installed (a pipeline, a test), `ManagedCryptoProviderFactory` creates managed ephemeral keys but
can't open key files.

The same settings can come from the `HkdfGuard` section of an `appsettings.json` shared with the
.NET port - the `KeyFiles` entry a pipeline emits is `{ "Version", "Path", "Algorithm" }` - and
pipeline-encrypted secrets from that file can be read back. Names match ignoring ASCII case, as
.NET's do; unlike .NET's binder, a name the section doesn't have is an error, not ignored, since a
typo would otherwise leave a default in place of what was meant:

```ts
import { readFileSync } from 'node:fs';
import { buildKeyRing, keyRingConfigFromOptions, keyRingOptionsFromJson } from '@runsecure/hkdfguard-dek';
import { EncryptedConfigurationReader, flattenJson, mapLookup } from '@runsecure/hkdfguard-encryptedconfig';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';

const appsettings = readFileSync('appsettings.json', 'utf8');
const ring = await buildKeyRing(keyRingConfigFromOptions(keyRingOptionsFromJson(appsettings), new NativeCryptoProviderFactory()));
const secrets = new EncryptedConfigurationReader(ring, mapLookup(flattenJson(appsettings)));
const n = await secrets.decrypt('ConnectionStrings:Admin', buffer);
```

## The native add-on

`@runsecure/hkdfguard-native-interop` calls the native library through its own small C add-on,
`native/hkdfguard_native.c`, compiled by node-gyp when the package is installed - so installing it
needs Python 3 and a C compiler (Visual Studio Build Tools on Windows). On Windows it
is linked with `/DEPENDENTLOADFLAG:0x800`, so the DLLs it imports - `wintrust`, `crypt32` and
`version` among them, none a KnownDLL - resolve from System32 only: Node loads an add-on with
`LOAD_WITH_ALTERED_SEARCH_PATH`, which would otherwise search its own folder first, letting a
planted `wintrust.dll` decide whether `HkdfGuard.dll` is trusted. All three add-ons (this one,
securefile's and options-certificate's) are compiled and linked with Control Flow Guard
(`/guard:cf`) on Windows, as well as ASLR and DEP, and on Linux with full RELRO (`-z relro -z now`),
a non-executable stack, `-fstack-clash-protection` and, on x64, `-fcf-protection=full`; each
Windows add-on's tests check its DependentLoadFlags and Control Flow Guard bits. Each package's
install script runs node-gyp with the running Node.js, never through a shell or a `PATH` lookup: the
node-gyp npm names (`npm_config_node_gyp`, when it is an absolute path), else one installed as a
package above the package being built - never one found from the working directory.
The add-on only
loads and calls the library; every verification rule (path ownership, code signature on Windows and
macOS, the dynamic linker's environment, what would be and what was actually loaded) is TypeScript,
and is tested on every platform. On Linux, before loading, the process's own dynamic linker is asked
in list mode (`ld.so --list`, what `ldd` uses) where it would find every library
`libhkdfguard.so.1` pulls in; each must pass the same ownership checks, so a dependency found
somewhere writable is refused before any of its code runs. The listing runs with the
`LD_LIBRARY_PATH`, `LD_PRELOAD` and `GLIBC_TUNABLES` the process started with, so it searches
where `dlopen` will. Those come from `/proc/self/environ`; if the process can't read it (`/proc`
isn't mounted, or the process made itself non-dumpable before first using the library), the load is
refused, because the current environment may no longer show what the linker read at startup.
`LD_PROFILE` and `LD_DYNAMIC_WEAK`, which change how symbols are bound and
have no production use, refuse the load. The Node.js executable's own `DT_RPATH`, which the linker
searches for every library's dependencies, must also name only folders that pass the ownership
checks (`$ORIGIN` is expanded; an empty or relative entry, or another token, is refused). It is
ignored, as the linker ignores it, when the executable has a `DT_RUNPATH`. After loading, each object `LD_PRELOAD` named without a
path must have been found in a trusted location. The Linux library is not
content-pinned: the loader enforces where it and its dependencies come from, not what they contain,
so verifying the packages when you install them is a required production step, not an optional
one. Check the downloaded package's build-provenance attestation
(`gh attestation verify <file> --repo <the native repository> --signer-workflow <the native repository>/.github/workflows/release.yml --source-ref refs/heads/main`,
or `--source-ref refs/tags/v0.9.4` for 0.9.4, which was released from its tag) before installing it, and the
installed files against the package manager's checksums (`dpkg --verify hkdfguard libhkdfguard1`,
or `rpm -V` on an RPM distribution) after, and again whenever the host's integrity is in question;
both print nothing when every file matches. See
[Getting started](docs/getting-started.md#1-install-the-native-package). On macOS, any `DYLD_*` variable but the
`DYLD_PRINT_*` diagnostics refuses the load, as dyld would look in a search path for the library's
dependencies as well as for the library. Every dependency the library names must be an absolute
path in dyld's shared cache, and after loading, the image dyld mapped must name the same version
and dependencies as the verified file, each of them loaded under its own name.

What the loader verifies is what the library links against - its import table and dependency
closure - and what was actually loaded for it. A library the native library itself loads later, by
name (`LoadLibraryExW` on Windows, `dlopen` on Linux, such as a TPM transport module), is found by
the operating system's own search, which these checks can't see in advance. So each native release
must keep those loads to trusted locations: on Windows, `HkdfGuard.dll` linked with
`/DEPENDENTLOADFLAG:0x800` (System32 only), as this package's add-on is; on Linux, its transport
modules from root's library directories.
On macOS the per-user install, `~/.hkdfguard/v1`, is loaded only when there is no system-wide one
and the application has called `allowMacUserInstall()` before first using the library: it is
verified by its path and then loaded by it, in a folder the user can write, so another process of
the same user could swap in a library of its own between the two. It is for developer machines;
production installs system-wide. Its location is found from the account database (the add-on's
`getpwuid_r`), never `$HOME`, and the library must be at least version 0.9.4 - its `LC_ID_DYLIB` current version,
covered by the signature - so an older signed release can't be planted in its place. On Windows
the same 0.9.4 floor applies to `HkdfGuard.dll`'s signed version resource, and a DLL with none is
refused. On Linux the library states its version in an ELF note from 0.9.5 on, which the loader reads
from the file, however it was installed: by a package, from the container overlay image or from the
tarball. 0.9.4 has no note, so the loader asks the package manager that owns the file (`dpkg-query`,
else `rpm`, run from `/usr/bin` with an environment of its own). A library with neither a note nor an
installed package that owns it is refused, and so is one without a note whose package is recorded as
0.9.5 or later, since it can't be that package's file. A
library that reports 0.9.4 but lacks the encrypt and decrypt functions is told apart by its exports:
`HkdfGuardNative.capabilities` says what the installed library supports, and a call into a missing
group fails with `UnsupportedPlatformError` without calling native code.

Certificate revocation: on Windows, once the signature and its pins have passed, the loader asks
WinVerifyTrust once more, now checking revocation across the signing chain and allowed to fetch
revocation data over the network. It refuses the library only when a certificate is definitely
revoked; if revocation can't be determined (offline, no data), it loads. A host whose network
silently drops traffic, rather than refusing it, may stall once, on the first load, until that
lookup times out. On macOS, once the signature and its requirement have passed, the loader checks
the signature again with `kSecCSEnforceRevocationChecks`, asking Apple's servers about the signing
certificates and the notarization. It refuses the library only when macOS reports one definitely
revoked (`errSecCertificateRevoked`, `errSecCSRevokedNotarization` or `CSSMERR_TP_CERT_REVOKED`);
any other result, such as servers it can't reach, lets the load continue, as on Windows. The
minimum library version still answers an older release signed before an identity was revoked.

On macOS the loader also reads each path component's extended ACL, which `ls -l`'s mode bits don't
show. An allow entry that gives anyone but the install's owners a write-type right (write, append,
delete, delete a child, write attributes, write the ACL, change the owner, or the generic write or
all rights, which `ls -le` doesn't show) refuses the load, as
the same grant in the mode bits would; administrators may hold one only on the system directories
above an install. Deny entries, read-only grants and inherit-only entries don't count. Remove an
entry with `chmod -a`.

**Which calls block.** Opening a key file, generating a native ephemeral key and releasing one run
on libuv's thread pool, so a TPM operation there never blocks the event loop. Encrypt and decrypt
are synchronous, as every protector and cache API is: one that has to reopen a session (after
`idle_seconds`, or once the key file changed) does a TPM operation, tens to hundreds of
milliseconds, on the calling thread. Keep the policy's `idle_seconds` above the application's quiet
periods.

The Windows library is `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll`, beside the `hkdfguard.exe`
tool; on Linux the tool is `/usr/bin/hkdfguard`. Every platform's library returns the same status
codes, number for number (`Status` in `packages/native-interop/src/status.ts`), and each
description says, on each platform, what to do about it there.

**Key files are opened only by the native library.** A key file is refused, when `buildKeyRing`
opens it, if it is missing, unreadable, the wrong size, not a wrapped DEK, written by a build before
0.9.4 (status -35: wrap it again), or holds what looks like an unwrapped key (32 raw bytes,
optionally followed by one line ending, or their hex or base64: treat that as a key exposure) - and
if its path isn't trusted (a link, junction or other reparse point, an 8.3 short name, a network,
mapped or SUBST drive, or a file or folder another account could write or replace), or isn't
beneath a key file root. A refusal throws `KeyFileRefusedError`, with `status` and an fs-style
`code`: `ENOENT`, `EACCES` (unreadable, untrusted or outside the roots),
`ERR_HKDFGUARD_INVALID_KEY_FILE` (size or contents) or `EIO`. The same status during a later call
(the library's refresh found the file changed) throws `NativeKeyError` with the
`KeyFileRefusedError` as its `cause`. There is no fallback that reads key files with Node's own
file I/O: whoever can replace a key file chooses the key new data is encrypted under.

### Locked session memory on Windows

The Windows native library locks each session's keys into RAM with `VirtualLock`: 28 KiB a
session, plus 4 KiB once per process. Windows bounds what a process may lock by its minimum working
set, which starts at 200 KiB - about six sessions - and the library never raises it. Under the
default `SessionRequireLockedMemory` of 1, the session past what fits fails with
`Status.memoryProtectionFailed` (-118). Call `NativeSessionMemory.reserve` once, early in startup,
before the first key ring is built:

```ts
import { NativeSessionMemory } from '@runsecure/hkdfguard-native-interop';

NativeSessionMemory.reserve(8 + 2);   // SessionMaxSessions, plus the native ephemeral keys held at once
```

Count every session the process holds at once:

- each key file, once per identity that uses it, up to the policy's `SessionMaxSessions` (8 by
  default, at most 64). Rings over the same key file share its session, and the session outlives
  the ring until it has gone unused for `SessionIdleSeconds` (15 minutes by default), so count a
  key file a ring used recently as well as one in use.
- each native ephemeral key held (`ephemeralKeyStorage: 'Native'`), up to
  `SessionMaxWrappedSessions` (16 by default, at most 256). Its session ends when its ring closes.
  Managed ephemeral keys lock nothing.

Sizing for the policy's limits (`8 + 16` by default) covers anything the library will open. Add
room for anything else the process locks. Each call adds to what earlier calls reserved, so call it
once. A process that holds no more than two or three keys at once doesn't need it.

It raises the maximum working set and then the minimum, keeping each limit hard or soft as it was
(soft by default: Windows doesn't hold the process to it, and only locked pages are guaranteed to
stay in RAM). It needs the "Increase a process working set" right
(`SeIncreaseWorkingSetPrivilege`), which Windows grants to Users by default; if Windows refuses, it
throws `WorkingSetError` (with Windows' error code as `windowsError`) and changes nothing. A count
that isn't a whole number from 1 to 320 throws `InvalidArgumentError`.
`NativeSessionMemory.bytesFor(sessions)` gives the number of bytes it adds.

On Linux and macOS it does nothing, so cross-platform code can call it unconditionally. There the
library locks with `mlock`, bounded by `RLIMIT_MEMLOCK`, which the service's configuration sets
(`LimitMEMLOCK=` in a systemd unit), not the process.

Don't set the policy's `SessionRequireLockedMemory` to 0 to avoid this: sessions then open with keys
that can be paged out to disk.

### Process hardening

The native library holds the DEKs, but plaintexts and managed ephemeral keys pass through your
process's memory, so a crash dump, or another process of the same user attaching a debugger or
reading that memory, could recover them. `hardenProcess()` calls the native library's
`hkdfguard_harden_process_with_flags` to close that off, on every platform:

| Platform | What it does |
|---|---|
| Windows | Crash reports leave out the heap, and the process's and its threads' access lists are replaced so only SYSTEM can read or write its memory, inject threads or duplicate its handles. Its own account keeps only query, synchronize and terminate. |
| Linux | Core dumps off (hard limit included), and the process marked non-dumpable, which also stops ptrace and `/proc/<pid>/mem` access by the same user. |
| macOS | Core dumps off and debugger attachment denied. Whether code can be injected depends on the host executable's code signature, which the library checks but can't change. |

Neither the native library nor any machine policy does this for you: it changes process-wide
state your application owns, so it is opt-in. Call it once, early in startup - after any privilege
drop on Linux, and on Windows before the process starts threads: threads that exist at the call
are covered, later ones keep the default access. In Node that means before the first asynchronous
`fs`, `crypto`, `dns` or `zlib` call and before building a ring (each starts libuv's thread pool),
and before any `worker_threads` worker:

```ts
import { hardenProcess } from '@runsecure/hkdfguard-native-interop';

hardenProcess();   // throws StatusError if it fails: don't start
```

Native debuggers, memory dumps and crash dumps stop working for the process. It is a same-user
barrier: it does not stop administrators, root, SYSTEM, `SeDebugPrivilege`, `CAP_SYS_PTRACE` or
the kernel, and it does not keep memory out of swap, the page file or hibernation files. Nor does
it cover Node's own inspector, which runs inside the process: don't run a hardened process with
`--inspect`, and on Linux and macOS start it with `--disable-sigusr1`, since otherwise any process
of the same user can open the inspector by sending it `SIGUSR1`.

`hardenProcess({ requireProtectedSignature: true })` is the strict form the native command-line
tools use: it fails unless no other process of the same user can debug or inject into this one.
An option `hardenProcess` doesn't know, or a value that isn't a boolean, throws
`InvalidArgumentError` before the native library is called.

- **Windows:** it also closes threads started later - libuv's thread pool included - and
  everything else the process creates afterwards without its own security descriptor (child
  processes, named pipes, named events), to its own account. Use it in a service that shares no
  objects with other processes by name: a `child_process` started afterwards, for example, can't
  be stopped by Task Manager, and a same-user client can't connect to a named pipe the process
  creates without a security descriptor.
- **macOS:** it fails unless the host executable is signed with the Hardened Runtime and without
  the `get-task-allow` or `DYLD_*` entitlements, so unsigned hosts such as a plain `node` can't
  use it. Without it, a weak signature is only logged.
- **Linux:** it adds nothing; the plain call already guarantees it.

**Node on Windows:** the plain call closes the threads that exist when it runs, and threads started
later keep the default access, which lets other processes of the same user read and change their
registers. Calling it before the first asynchronous call keeps libuv's thread pool covered, but
nothing in a real service stays that disciplined: any dependency's first `fs.promises` or `crypto`
call, a `worker_threads` worker, or a later key file open starts threads that plain mode leaves open. So
**use `requireProtectedSignature: true` for a Windows service**: it closes later threads too.

**Node on Linux, `worker_threads`:** clearing the dumpable flag - as `hardenProcess` does, and as
the kernel does at a privilege drop - makes the process's `/proc/self` files root's, so its own
account can no longer read `/proc/self/environ`. The library's load-time policy reads it, to check
the environment the process started with; a Worker that first uses the library after either step
fails with `UntrustedError`. Use the library from the main thread, or open each Worker's keys
before hardening or dropping privileges.

## Reading secrets from a folder, one file per secret

`FilePerSecretCache` (package `@runsecure/hkdfguard-cache`) is a `ProtectedReadOnlyCache` over a
local folder holding one file per secret: the file named `Db-Password` holds that secret's value,
already encrypted and formatted (`enc::v3::...`). Nothing is read up front: the first lookup of a
name reads that one file, checks its value authenticates, and caches it in memory still encrypted,
exactly as the file holds it. Every later lookup is served from memory:

```ts
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { FilePerSecretCache } from '@runsecure/hkdfguard-cache';
import { KeyFileTrust } from '@runsecure/hkdfguard-securefile';

const deployers = new KeyFileTrust({ windowsPrincipals: ['S-1-5-21-...-1005'] }); // the account that deploys secrets
const secrets = new FilePerSecretCache('C:\\HkdfGuardSecrets\\myapp', deployers, ring, new DefaultFormatProvider());

const result = new Uint8Array((await secrets.maxDecryptedLength('Db-Password')) ?? 0);
const written = await secrets.decrypt('Db-Password', result); // 0 if there's no such file
```

Each file must be encrypted for its own name, with the purpose `configurationPurpose(name)` (from
`@runsecure/hkdfguard-abstractions`). That is what a `PipelineDataProtector` writes for the secret
identifier `name`, and what `ring.createProtector(configurationPurpose(name))` writes. A file copied
under another name fails with an `AuthenticationFailedError` when it is loaded, and isn't cached, so
a corrected file is read on the next lookup.

Every file is read through `readTrustedFile` (package `@runsecure/hkdfguard-securefile`), so it is
refused, with a `KeyFileError` whose `code` is `'EACCES'`, unless it and every folder above it are
owned and modifiable only by the operating system's administrators and the principals the
`KeyFileTrust` adds. Add the account that deploys secrets, never the one the application runs as:
one that can rewrite its own secrets can be made to roll one back. A file is refused too, with
`EPERM`, when the file or any folder on its path is on a volume that an ordinary user mounted, or
on a network filesystem (refused with `EACCES`). On such volumes, what the checks read is decided
by a server, a user's disk image or FUSE daemon, or a virtual machine's host. This covers:
- on Linux, network filesystems (NFS, SMB, AFS and the like), cluster filesystems and disks several
  machines share (CephFS, Lustre, GPFS, BeeGFS, OCFS2, GFS2 and the like), and a virtual machine
  host's shared folders (9P, vboxsf, vmhgfs, prl_fs, virtiofs);
- on Linux, FUSE that root didn't mount;
- on macOS, a volume whose owner isn't root, such as a disk image attached with
  `hdiutil attach -owners on` or a macFUSE volume.

The folders a symbolic link leads away from are checked as well as the file's own. A FUSE daemon
that never answers can still stall the read, so keep trusted files off FUSE you don't control.

Docker Desktop's bind mounts are accepted. On a Mac they are a `fakeowner` filesystem, on which a
host folder's files read as root's inside the container, whoever owns them on the host. So the host
account decides what passes there. That suits development. In production, keep trusted files on
the container's own filesystem, or on the host's through a Linux bind mount, which keeps real owners.

A name is a file name: 1-255 ASCII letters, digits, `-`, `_` and `.`, not starting with `.`, so it
can't reach outside the folder. Any other name (for example `ConnectionStrings:Admin`), a missing
or empty file and a missing folder all resolve to 0, so the cache can sit in a
`ProtectedCacheCollection` beside other sources (before any remote one: a source that fails fails
the lookup); a missing secret isn't remembered, but the folder is listed at most once every five
seconds (`FilePerSecretCache.LISTING_LIFETIME_MS`), however many lookups are made, so a file added or
renamed is found within that time. Names match ignoring
ASCII case on every platform, as values are bound: `DB-PASSWORD` finds the file `db-password`, on
Linux too, and a folder holding both is refused for that name. A file over 64 KiB
is refused with a `KeyFileError` whose `code` is `ERR_HKDFGUARD_FILE_TOO_LARGE`, read no more than
one byte past that; any other read failure rejects with the `KeyFileError` `readTrustedFile` reports.
A file is read as `readTrustedFile` reads it: on the calling thread, except on Windows, where the
open is made on one of the securefile add-on's two open threads. Any account that may read a file
can hold its open up for five seconds with an opportunistic lock; after that the path is refused
with `EBUSY` for 30 seconds without being opened again. Lookups of one path open it one at a time,
so concurrent lookups of a held-up file wait on the one open and then are refused with it. The two
open threads are the add-on's own, shared by the whole process - the main thread, every Worker and
every installed copy of the package - and the per-path queue and the 30 seconds are too, so held-up
files take at most those two threads, never libuv's thread pool (`dns.lookup`, async `fs`, crypto
and zlib), and other lookups wait their turn. Limit who may read the folder to the service and its
deployers. A cached
value isn't refreshed: a changed file is picked up by a new cache instance.

### All the secrets in one JSON file

`JsonSecretsFileReadOnlyCache` (package `@runsecure/hkdfguard-cache-jsonsecretsfile`) reads the
same values from one JSON file instead - the object a pipeline's `writeJsonSecrets` writes, each
member a secret's name mapped to its encrypted value:

```ts
import { JsonSecretsFileReadOnlyCache } from '@runsecure/hkdfguard-cache-jsonsecretsfile';

const secrets = new JsonSecretsFileReadOnlyCache('/etc/myapp/secrets.json', deployers, ring, new DefaultFormatProvider());
const result = new Uint8Array((await secrets.maxDecryptedLength('Db-Password')) ?? 0);
const written = await secrets.decrypt('Db-Password', result); // 0 if the file holds no such secret
```

The whole file is read through `readTrustedFile` on the first lookup, under the same trust rules,
and every value in it is authenticated under its name before any is kept: one that fails, names a
key version the ring doesn't hold, or a file that isn't exactly that object (an
`InvalidSecretDataError`: a name that isn't a secret's name or appears twice in any case, a value
that isn't a non-empty string) refuses the whole file. The refusal answers every lookup until the
file changes (its identity, size or times) or 30 seconds pass, then the file is read again.
Names follow `FilePerSecretCache`'s rule and match ignoring ASCII case; a missing file reports every
secret missing, and isn't remembered. A file over 1 MiB (`maxFileLength`) is refused with a
`KeyFileError` `ERR_HKDFGUARD_FILE_TOO_LARGE`. Concurrent lookups share one load.

## Caching secrets from a secret store

The four `cache-*` packages are `ProtectedReadOnlyCache`s over a secret store. Each one fetches a
secret the first time it is looked up, encrypts it under the key ring's current key, bound to its
name, and from then on holds only the ciphertext. Nothing is listed or fetched up front. A name is a
secret's name, optionally followed by `#` and a key: `app-config#api-key` is the `api-key` member of
the JSON object the secret `app-config` holds, and `app-config` is the whole value. One fetch caches
the whole value and every key, and concurrent lookups of one secret share that fetch. A missing
secret reads as 0 bytes, and is remembered as missing for `missLifetimeMs` (5 seconds by default, 0 to
turn it off, at most 1,024 names at once), so repeated lookups of it don't each call the store and a
secret just created can take that long to appear; a fetch that fails is never remembered. Aborting a lookup's `signal` stops that lookup; the
fetch is aborted only when it was that lookup's own.

The response body is taken out of the SDK's response before the SDK parses it, so the secret never
becomes a JavaScript string; the SDK parses a copy with the value blanked out, and every buffer that
held it is zeroed. What can't be zeroed (the HTTP stack's own buffers, and the Vault token in a
request header) is described in each package's module documentation.

```ts
import { SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { ProtectedCacheCollection } from '@runsecure/hkdfguard-cache';
import { AwsSecretsManagerSecretCache } from '@runsecure/hkdfguard-cache-awssecretsmanager';

const client = new SecretsManagerClient({});  // the application creates, configures and owns the client
const secrets = new AwsSecretsManagerSecretCache(client, ring);
const caches = new ProtectedCacheCollection(localCache, secrets);

const result = new Uint8Array((await caches.maxDecryptedLength('prod/app-config#api-key')) ?? 0);
const written = await caches.decrypt('prod/app-config#api-key', result);
```

| Store | Package | How the body is captured |
|---|---|---|
| AWS Secrets Manager | `@runsecure/hkdfguard-cache-awssecretsmanager` | a deserialize-step middleware on each `GetSecretValueCommand` the cache sends, never on the client |
| Azure Key Vault | `@runsecure/hkdfguard-cache-azurekeyvault` | a per-retry pipeline policy on the cache's own `SecretClient`, reading the body as a stream |
| Google Cloud Secret Manager | `@runsecure/hkdfguard-cache-googlesecretmanager` | the gRPC call made on the client's own channel with the cache's response deserializer, so no protobuf message holds the payload |
| HashiCorp Vault | `@runsecure/hkdfguard-cache-hashicorpvault` | the HTTPS response streamed straight into the parser |

A cache or pipeline writer refuses, with `InvalidArgumentError`, a connection that wouldn't protect
the secret:

- **AWS**: a request to an `http` endpoint other than loopback, or through the SDK's own request
  handler with an `https.Agent` that doesn't verify certificates or replaces the host name check. A
  request handler of your own makes its own connections, which can't be checked.
- **Azure**: `redirectOptions`, `allowInsecureConnection` or an `agent` that doesn't verify
  certificates among the client options. No redirect is followed: Key Vault sends none, and
  following one would send the bearer token again. `tlsOptions` may hold only `ca`, `cert`, `key`,
  `passphrase`, `pfx` and `rejectUnauthorized: true`.
- **Vault**: see [Use the HashiCorp Vault client](docs/how-to/use-hashicorp-vault-client.md). The same rules
  for the address, the agent and the mount path hold for the cache and the writer.

`NODE_TLS_REJECT_UNAUTHORIZED=0` counts as not verifying, unless the agent sets `rejectUnauthorized: true`.

Each package's module documentation (`src/index.ts`) covers its names, options and errors.

### Secret cache integration tests

Each `cache-*` package has integration tests that read a real secret. They are reported as skipped,
never passed, until the secret is named. Set the matching `..._SECRET_JSON` variable to the JSON
object the secret holds, and the tests also compare the whole value and every key with it. The
variables are the ones the .NET, Java and Python tests read, from the environment or the settings
file at the repository root. A settings file names secrets and test values only, never a credential,
and `.gitignore` excludes it.

| Store | Variables | Settings file | Signs in with |
|---|---|---|---|
| AWS Secrets Manager | `HKDFGUARD_TEST_AWS_SECRET_NAME`, `HKDFGUARD_TEST_AWS_SECRET_JSON` | `aws.test.properties` | the access keys in the environment, else `~/.aws/credentials` only |
| Azure Key Vault | `HKDFGUARD_TEST_AZURE_SECRET_ID`, `HKDFGUARD_TEST_AZURE_SECRET_JSON`, `HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS` | `azure.test.properties` | `DefaultAzureCredential` |
| Google Cloud Secret Manager | `HKDFGUARD_TEST_GOOGLE_SECRET_NAME`, `HKDFGUARD_TEST_GOOGLE_SECRET_JSON` | `google.test.properties` | Application Default Credentials |
| HashiCorp Vault | `HKDFGUARD_TEST_VAULT_ADDR`, `HKDFGUARD_TEST_VAULT_SECRET_NAME`, `HKDFGUARD_TEST_VAULT_CACERT`; `HKDFGUARD_TEST_VAULT_TOKEN` and `HKDFGUARD_TEST_VAULT_SECRET_JSON` from the environment only | `vault.test.properties` | the token |

The how-to guides set up each store:
[AWS Secrets Manager](docs/how-to/run-aws-secrets-manager-cache-integration-tests.md),
[Azure Key Vault](docs/how-to/run-azure-key-vault-secret-cache-integration-tests.md),
[Google Cloud Secret Manager](docs/how-to/run-google-secret-manager-cache-integration-tests.md),
[HashiCorp Vault](docs/how-to/run-hashicorp-vault-cache-integration-tests.md). Every other secret
cache test runs against a fake store, reached through the store's own client where it has one, and
sends nothing over the network. The `pipeline-*` writers' tests run the same way, against the same fakes, and
each runs the shared `SecretPipelineWriter` contract (`secretPipelineWriterContract` in
`packages/test-support`, the port of .NET's `SecretPipelineWriterContractTests`) as well as its own.

## Writing secrets from a store as files, in a pipeline

The four `pipeline-*` packages are the end of a deployment pipeline, which runs where no native
library or KEK is. Each `SecretPipelineWriter` is given a fixed list of secret names and a
`PipelineDataProtector`; `pullSecrets()` reads each secret once - however many of its keys are
listed - and encrypts every value at once, bound to its file name, keeping only the ciphertext;
`writeProtectedSecretFiles(folder)` then writes one file per secret, the folder layout
`FilePerSecretCache` reads at runtime. No key ring is involved: the protector's key is the only one,
delivered to the host's `hkdfguard wrap` once the files are written (see
[Deliver a DEK](docs/how-to/deliver-a-dek.md)). The writers never depend on the
runtime `cache-*` packages.

On a Linux runner the DEK can stay out of Node altogether.
`@runsecure/hkdfguard-cryptoprovider-pipelineagent`'s `PipelineAgent` goes where the protector does, and has
the native `hkdfguard-pipeline` tool generate the DEK in locked memory, encrypt each value and seal the
DEK to the hosts. See
[Keep the DEK out of the pipeline's process](docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux).

A name is a secret's name, optionally followed by `#` and a key: `prod/app#password` is the
`password` member of the JSON object `prod/app` holds, written as `prod__app__password` (each `/`
and `#` becomes `__`) and bound to that file name, so it decrypts as that name in
`FilePerSecretCache` and a renamed file fails authentication. A name whose file name
`FilePerSecretCache` can't read, or two whose file names differ only in case, are refused when the
writer is created. So that a file name comes from only one secret name, so is a name that holds
`__`, has `_` beside `/` or `#` (`a_/b`, `a#_b`), has an empty part (`/a`, `a/`, `a//b`) or has `/`
or `#` in its key (`a#b/c`); a `_` anywhere else is fine (`orders_db/api_key#value_1` is
`orders_db__api_key__value_1`). The one pair left, `a/b` (the secret at `a/b`) and `a#b` (key `b`
of the secret `a`), both write `a__b`: one writer refuses the two together, and where several runs
or writers share a folder, `writeProtectedSecretFiles(folder, { replaceExisting: false })` writes
nothing if any of its files (in any case) is already there, rejecting with an `EEXIST` error, so
one run can't replace another's value. The default replaces each file, as before. See
[Name the secrets](docs/how-to/deliver-a-dek.md#name-the-secrets). A missing secret, key or empty value is reported once every secret has been
read, by a `SecretsNotFoundError` naming them all. The rest are kept, but writing them is refused
(`ERR_HKDFGUARD_INVALID_STATE`) until a pull finds every secret, so a pipeline that carries on after
the error can't deliver an incomplete set. If some secrets really are optional, make the writer with
`allowPartial: true`. Any other failure keeps nothing. A value that isn't UTF-8 text is refused with `InvalidSecretDataError`:
the protector encrypts text. As in the caches, each response body is taken before the SDK parses
it, so no value becomes a JavaScript string, and every buffer that held one is zeroed.
`writeProtectedSecretFiles` and `writeJsonSecrets` write each file whole to a temporary name in its
folder and rename it into place, mode 0644 in a 0755 folder (never wider, whatever the umask), so a
reader never sees a partial file and a symbolic link planted at a secret's path is replaced rather
than written through; a folder that is itself a symbolic link is refused. So is one that anyone but
this user and administrators could change, or swap for another through a folder above it. On Linux
and macOS that is read from the owner, the mode and the access control list, the list through
`securefile`'s add-on, so the add-on must be built where the pipeline runs. On Windows
that is read from the owner and access control list of the folder and every folder above it, and
includes most folders made directly under a drive's root.

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';
import { AwsSecretsManagerSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-awssecretsmanager';

const protector = new PipelineDataProtector(new DefaultFormatProvider(), 3, AeadAlgorithm.Aes256Gcm);
const writer = AwsSecretsManagerSecretPipelineWriter.create(protector, ['prod/app#username', 'prod/app#password', 'prod/api-key']);
try {
  await writer.pullSecrets();
  await writer.writeProtectedSecretFiles('/etc/hkdfguard/secrets/myapp'); // prod__app__username, prod__app__password, prod__api-key
} finally {
  await writer.close();
}
// Then deliver the key - protector.writeDek(child.stdin) into hkdfguard seal-dek or wrap --dek-stdin -
// emit the host's KeyFiles entry { Version: 3, Path, Algorithm: 'Aes256Gcm' }, and close the protector.
```

The same secrets can go to another host without touching the local disk: each writer streams them
to a `Writable`, such as the stdin of an `ssh` child process. `writeProtectedSecretFilesTo` writes a
PAX tar archive of the files `writeProtectedSecretFiles` would write (one regular file per secret,
mode 0644, readable by GNU tar and bsdtar) for `ssh -T host sudo -n tar -x --no-same-owner -f - -C
/etc/hkdfguard/secrets/myapp`; `writeJsonSecretsTo` writes the JSON `writeJsonSecrets` would, for
`ssh -T host sudo -n tee /etc/myapp/secrets.json`. `writeJsonSecrets(file)` writes that JSON - one
object, each file name mapped to its encrypted value, in ordinal order, indented, UTF-8 without a
BOM, byte for byte what the .NET writer writes on the same platform - for
`JsonSecretsFileReadOnlyCache` to read. Each resolves once the stream has accepted the last byte,
writing the next piece only once the stream has accepted the one before, and leaves the stream
open: end it, so the remote command sees the end of its input. The remote `tar` replaces any file
already there, as `writeProtectedSecretFiles` does by default: where runs share a folder, unpack
into one just emptied, or add GNU tar's `--keep-old-files`. The protector's
`writeDek(stdin)` writes its key the same way, as `hkdfguard wrap --dek-stdin` and `seal-dek --dek-stdin` read it, from a
buffer zeroed once the write calls back - so use a stream that is done with the bytes by then, as a
child process's stdin is, never one that hands the buffer on, such as a `PassThrough`.

```ts
import { spawn } from 'node:child_process';
import { once } from 'node:events';

const tar = spawn('ssh', ['-T', 'deploy@app1', 'sudo', '-n', 'tar', '-x', '--no-same-owner', '-f', '-', '-C', '/etc/hkdfguard/secrets/myapp'],
  { stdio: ['pipe', 'inherit', 'inherit'] });
await writer.writeProtectedSecretFilesTo(tar.stdin);
tar.stdin.end();
const [code] = await once(tar, 'exit');
if (code !== 0) throw new Error(`tar on app1 failed with ${code}`);
```

| Store | Package | Writer |
|---|---|---|
| AWS Secrets Manager | `@runsecure/hkdfguard-pipeline-awssecretsmanager` | `AwsSecretsManagerSecretPipelineWriter`: the caller's `SecretsManagerClient`, or `create(protector, names, config)` for one of its own |
| Azure Key Vault | `@runsecure/hkdfguard-pipeline-azurekeyvault` | `AzureKeyVaultSecretPipelineWriter(vaultUrl, credential, protector, names)` |
| Google Cloud Secret Manager | `@runsecure/hkdfguard-pipeline-googlesecretmanager` | `GoogleSecretManagerSecretPipelineWriter`: the caller's `SecretManagerServiceClient`, or `create(projectId, protector, names)` for one of its own |
| HashiCorp Vault | `@runsecure/hkdfguard-pipeline-hashicorpvault` | `HashiCorpVaultSecretPipelineWriter(address, tokenSource, protector, names, options)`, a name without a key reading `defaultKey` (`value`) |

Only encrypted values are written, but `FilePerSecretCache` refuses a folder or file anyone but the
administrators and the principals its `KeyFileTrust` adds can modify: write them where the
deployment can set that, or set it once they're written. Each package's module documentation
(`src/index.ts`) covers its names, options and errors.

## Resolving configuration templates from the caches

`@runsecure/hkdfguard-integration-configurationresolver` fills the `${name}` items in a template - a
connection string, a configuration file - with values from any protected cache. It is the port of
.NET's `HkdfGuard.Integration.ConfigurationResolver`, and holds the parts of ConfigurationResolver it
needs too, so it depends only on the abstractions and diagnostics packages. Each value is decrypted
straight into the destination, or into a buffer that is zeroed, and never becomes a string.

```ts
import { ConfigurationItemReader, ConfigurationResolverBuilder, DefaultToken } from '@runsecure/hkdfguard-integration-configurationresolver';

const template = 'Host=db.internal;Password=${prod/app-config#password}';
const token = new DefaultToken();
const reader = new ConfigurationItemReader(token);
reader.readKeys(template); // only the keys read from the trusted template are looked up

const resolver = new ConfigurationResolverBuilder().withToken(token).withReader(reader).addProtectedCache(caches).build();
const connectionString = new Uint8Array(1024);
const length = await resolver.resolve(template, connectionString);
```

`ResolvingProtectedCacheCollection` is a `ProtectedCacheCollection` that resolves the templates its
template sources hold, on their first lookup, and caches each result encrypted under the key ring, so
anything that reads a cache reads resolved templates. Only a source added with `addTemplateSource`
holds templates: one added with `add`, such as a shared secret store, has its values returned as
stored. See
[Resolve configuration templates](docs/how-to/resolve-configuration-templates.md).

## Opening a certificate from a store, a provider or a file

`@runsecure/hkdfguard-options-certificate` opens the certificate a `Certificate` configuration section
names - the .NET port's keys, read by `certificateOptionsFromJson` - from the Windows certificate
store, a macOS keychain, an OpenSSL 3 provider on Linux (tpm2-openssl, pkcs11-provider) or a
password-protected PKCS#12 or PEM file whose password comes from a protected cache. A store's key
stays in CNG or the keychain: `sign` and `decrypt` call the store through the package's own add-on,
and TLS from it is refused, as Node's OpenSSL can't reach it. A file's key is decrypted by the
PKCS#12/PBES2 reader HkdfGuard's packages share (in `abstractions`) and held sealed; a provider's key is the provider's object in
Node's OpenSSL, which loads the provider from `--openssl-config`. Every certificate and key file is
read through `readTrustedFile` (`securefile`): one that anyone but administrators and the loader's
`KeyFileTrust` (`fileTrust`, administrators only by default) could have written or replaced - or a
folder above it, or a link on the way - is refused, since whoever can replace a key file chooses
the key the application serves TLS with, or signs as.

```ts
import { createServer } from 'node:https';
import { CertificateOptionsLoader, certificateOptionsFromJson } from '@runsecure/hkdfguard-options-certificate';

const certificate = await new CertificateOptionsLoader({ passwords: caches }).load(certificateOptionsFromJson(appsettings));
const server = createServer(handler);
certificate.configureServer(server); // a File or Linux source; a store's key signs and decrypts only
```

See [Open a certificate from a store, a provider or a file](docs/how-to/use-certificate-options.md).

## Development

Node.js 22 or later (see `.nvmrc`), with Python 3 and a C compiler for the add-on.

```sh
npm install   # also compiles the native add-on
npm test      # builds every package, then runs each package's tests (node:test)
```

## Testing

Every package has tests beside its source (`src/*.test.ts`). `scripts/check.sh` runs what CI runs -
a clean `npm ci` (compiling the add-on), a forced build that type-checks every platform's loader,
each package's tests, `npm audit` of the runtime dependencies, and a dry-run `npm pack` of every
published package to check it ships no tests or sources - from any host:

```sh
scripts/check.sh                                 # everything
scripts/check.sh packages/native-interop         # one package's tests
npx -y -p node@22.24.0 -p npm@10.9.11 -c scripts/check.sh # with an older node or npm on PATH
```

With an older node or npm, `nvm use` (which reads `.nvmrc`) is the simpler switch. The `npx` line
pins exact versions on purpose: `npx` installs whatever a range such as `node@22` matches, without
asking, and runs its install scripts.

The securefile package's rules are tested against simulated filesystems and security descriptors on every
platform, and against real files on Windows, Linux and macOS (each platform's suite skipped on the
others); on Linux the real-file tests use `keyFileDirectory`'s private folder, so run them as a
non-root user to cover the refusals root would pass.

The certificate options' tests run against certificates they make and other tools' PKCS#12 and PKCS#8
files, with TLS handshakes over a local server; their suites against real key storage are opt-in -
`HKDFGUARD_TEST_WINDOWS_CERT_STORE=1` (throwaway CNG certificates in CurrentUser\My, removed
afterwards), `HKDFGUARD_TEST_MACOS_KEYCHAIN=1`, and `HKDFGUARD_TEST_OPENSSL_PROVIDER` with a provider
key - see [Open a certificate from a store, a provider or a file](docs/how-to/use-certificate-options.md).

The native tests make real calls against a provisioned service. They are reported as skipped,
never passed, unless the test service exists: on Windows and macOS the tests find it by themselves
(by generating a wrapped DEK under it, and through the provisioning tool's `status` command,
respectively); on Linux, and for any other service, set `HKDFGUARD_TEST_SERVICE`.
`HKDFGUARD_TEST_SERVICE_OTHER` names a second provisioned service for the cross-service isolation
tests. To provision a test host, run from `packages/native-interop`:

- Linux: `sudo scripts/provision-linux-test-key.sh` (the TPM-backed test KEK, `<service>.other`, the
  policy, and the key file folder `/var/lib/hkdfguard/keys/<user>-tests`; `--remove` undoes it)
- macOS: `scripts/provision-macos-test-key.sh` as the account that runs the tests (`--remove` retires the KEK)
- Windows: `./scripts/provision-windows-test-key.ps1` from an elevated PowerShell (the KEK and the
  key file folder `%SystemDrive%\HkdfGuardKeys\<user>-tests`; `-Remove` retires the KEK)

Each checks the installed tool (`hkdfguard.exe`, `/usr/bin/hkdfguard`, or the macOS install directory's
`hkdfguard`) against the same pins the loader applies before
running it, and prints the `npm test` command to run next. Every platform's script provisions the
same default test service, `com.hkdfguard.integration.test.221` (`DEFAULT_TEST_SERVICE` in the
tests) - the KEKs every port's copy provisions, so one host serves all the ports' tests.

**Key files beneath the roots:** the native library opens a key file only beneath its policy's key
file roots, so the tests that write key files put them in private folders from
`nativeKeyFileDirectory` in `packages/test-support`: inside `/var/lib/hkdfguard/keys/<user>-tests`
on Linux, `~/.hkdfguard/node-tests` on macOS (a Mac with a policy installed must list `~/.hkdfguard`
in `KeyFileRoots`), and `<first root>\<user>-tests` on Windows. Without that folder those tests are
skipped, saying why. The test that a key file outside the roots is refused (-40) runs only with
`HKDFGUARD_TEST_KEY_FILE_ROOTS=1`. Two policy-gated tests run only when the policy matches:
`HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS=1` (with `[session] max_wrapped_sessions = 1`) and
`HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS=60` (with `[payloads] encrypt_max_age_seconds = 60`).

**Benchmark:** `node packages/integration/dist/native-benchmark.js` (after a build) times
`NativeCryptoProvider`'s encrypt and decrypt over a key file and over a native ephemeral key, at
32 B, 1 KiB and 64 KiB for both algorithms, plus a `DataProtector` round trip through a ring over
each. It finds the service and key file folder as the tests do, and prints the median of several
samples (`--samples=7`, `--sample-ms=200` by default). It isn't a test, so `npm test` never runs it.

The tests against the real system and the installed native library are in three platform suites
in `packages/native-interop/src`, each skipped as a whole on the other platforms and each
case skipped with its reason when what it needs is missing - never passed:

| Suite | Runs | Needs, beyond its platform |
|---|---|---|
| Linux: `linux.test.ts` (loader against the real filesystem and dynamic linker; the library's contract) | Linux | Path, `/proc` and libc checks: nothing. Installed-library checks: the `libhkdfguard1` package. Contract tests: the package and `HKDFGUARD_TEST_SERVICE`; some also `HKDFGUARD_TEST_SERVICE_OTHER` or `/usr/bin/hkdfguard` |
| macOS: the `macOS loader` suite in `native.test.ts` (location and signature checks, the provisioning tool refused as a library, probes, the default test service found only when provisioned) | macOS | The library and `hkdfguard` installed (system or per-user); the rest need nothing |
| Windows: `windows.test.ts` (loader: fixed path, planted file, junction, unsigned, tampered, not a PE image, the installed signer and mapped module, `hkdfguard.exe` refused as not a DLL) | Windows | `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll` (and `hkdfguard.exe`) installed |

What every platform shares - loading once, encrypt and decrypt round trips under both algorithms,
direct binding calls, too-small buffers, tampered values, another service's payload - is the
`installed native library` suite in `native.test.ts`; the gating all of them use is in
`src/installed.test-support.ts`.

**Pipeline agent:** `@runsecure/hkdfguard-cryptoprovider-pipelineagent` is tested end to end against the
real `hkdfguard-pipeline` (`pipeline-agent.test.ts` in `packages/integration`), on Linux. The tests need
no installed library or provisioned service, only a checkout of `hkdfguard-native-linux` and Rust to
build it with. `scripts/check.sh` reports them as skipped; this runs them:

```sh
scripts/check-pipeline-agent.sh ../hkdfguard-native-linux
```

`packages/integration` holds the end-to-end tests over the real native library - the port of the
.NET `NativeEndToEndTests`: key files (`native-keyfiles.test.ts`), native ephemeral keys and their
rotation (`native-ephemeral.test.ts`), a pipeline's values read back on the host under each
algorithm (`pipeline-to-host.test.ts`), the policy-gated tests (`native-policy.test.ts`) and
protected-secret files (`native-secrets.test.ts`, Linux). It is a private workspace, never
published, so the published packages never depend on each other; it runs against the same test
service and is skipped the same way.

**macOS:** in the native library's legacy keychain mode the KEK's access list names the binary
that created it, so the first native call from each `node` executable is answered with a keychain
dialog in a logged-in session - click "Always Allow" - and with status -18 where there is no UI.
The first call under each service is made in a short-lived child process (the same `node`
executable, so "Always Allow" there answers for the tests too) that is killed after 60 seconds, and
the tests then fail with a message saying so rather than hang.

`hardenProcess()` hardens the whole test process, so its tests against the real library
(`src/hardening.test.ts`: Windows and Linux) run only with `HKDFGUARD_TEST_PROCESS_HARDENING=1`.
`node --test` runs each test file in its own process, so the rest of the suite is never hardened.
On Windows the check that the process's own account can no longer open it for reading is made by a
second process of that account - Windows PowerShell, calling `OpenProcess` by the test process's
pid - so the shipped add-on carries no test-only export:

```sh
cd packages/native-interop
HKDFGUARD_TEST_PROCESS_HARDENING=1 node --test-name-pattern="closes the process" dist/hardening.test.js
HKDFGUARD_TEST_PROCESS_HARDENING=1 node --test-name-pattern="requireProtectedSignature" dist/hardening.test.js
```

## Continuous integration and releases

The **CI** workflow (`.github/workflows/ci.yml`) runs on every push to `main` or `develop`, every
pull request, and on demand. It calls the reusable `build.yml`, which runs `scripts/check.sh` on
Ubuntu, macOS (Apple silicon) and Windows - so the native add-on is compiled by each platform's own
C toolchain. GitHub's runners have no HkdfGuard native library, so the native round trips are
reported as skipped there; a self-hosted runner with a provisioned test service runs them too. Its
`pipeline-agent` job runs `scripts/check-pipeline-agent.sh` against a commit of `hkdfguard-native-linux`
pinned in `build.yml`. Nothing moves that commit automatically: when `hkdfguard-pipeline` changes, update
it there, so that CI tests the agent against the new tool. No secrets, no write permissions.

Every package is released together, at one version. A release is started by hand from `main`,
never by pushing a tag:

```sh
node scripts/set-version.mjs 0.2.0 && npm install   # every package, and every pin between them
git commit -am "Release 0.2.0"                      # then merge it to main
gh workflow run release.yml --ref main -f version=0.2.0
```

The **Release** workflow (`release.yml`) then:

1. **version**: requires `main`; checks the version (`scripts/release-tag.sh`), refusing it unless
   every package and every reference between them is already at it; and refuses a version whose
   tag already exists.
2. **build**: the same `build.yml` CI runs, on every OS.
3. **pack**: builds and packs every published package once, from that commit, recording each
   tarball's SHA-256. It has no signing rights, so nothing that runs from the lockfile can mint a
   token.
4. **attest**: checks each tarball against its SHA-256 and attests its build provenance
   (`gh attestation verify <file> --repo runsecure/hkdfguard-node --signer-workflow runsecure/hkdfguard-node/.github/workflows/release.yml --source-ref refs/heads/main`),
   in the `release` environment, so nothing is attested until its reviewers approve. Name the
   workflow and the branch when you verify: `--repo` alone accepts an attestation made by any
   workflow of the repository, on any branch.
5. **publish-npm**: checks the tarballs again and publishes exactly those to npm with
   **provenance** - a Sigstore-signed statement of the repository, workflow and commit each was
   built from, which `npm audit signatures` verifies - through npm **trusted publishing**, so no
   long-lived npm token is stored. It runs in the `release` environment, and only once the
   repository variable `HKDFGUARD_PUBLISH_NPM` is `true`. A pre-release suffix (`1.0.0-rc.1`)
   goes to the `next` dist-tag, and `latest` never moves to a lower version.
6. **github-release**: creates the tag `v<version>` on that commit, and the GitHub Release with
   the tarballs and their SHA-256s, in the `release` environment too. Versions `0.x`, and any with
   a pre-release suffix, are published as GitHub pre-releases.

What keeps a release to reviewed code is set in GitHub, not in the workflow, which anyone who can
push a branch can edit. The `release` environment deploys only from the `main` branch, and needs
one reviewer: the maintainer, who also starts releases. So a release started from any other
account waits for the maintainer, but self-review isn't prevented. The gate doesn't hold against
an administrator either: one can turn the environment's rules off, publish, and turn them back on.
A tag ruleset on `v*` restricts who can create tags. npm's trusted publisher for each package names that environment, so a run of an
edited workflow from another branch can't publish.

npm has no author signing like Authenticode; provenance, the registry's own signature and the
GitHub attestation are how a package's origin is proved. Nothing shipped is a binary - the add-ons
are compiled on each consumer's machine - so there is nothing to Authenticode-sign or notarize; the
header of `release.yml` says where that would go if prebuilt add-on binaries are ever shipped, and
lists the one-time npm and GitHub setup publishing depends on. Third-party actions are pinned to
full commit SHAs.

The cloud SDKs and `@opentelemetry/api` are declared with caret ranges (`^`), so an application
deduplicates them with its own copies and takes their security fixes without waiting for a
HkdfGuard release; the `@runsecure/hkdfguard-*` packages depend on each other at exact versions.
Pin what you deploy with your own lockfile. This repository's lockfile, every devDependency and the
SHA-pinned actions are kept current by Dependabot (`.github/dependabot.yml`), which waits until a
version has been public for seven days before proposing it, and groups each SDK's packages
together; every proposal goes through CI and review.
