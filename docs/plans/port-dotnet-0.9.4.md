# Plan: port hkdfguard-dotnet 0.9.4 to hkdfguard-node

**Date:** 2026-12-21 · **Branch:** `feature/AddNativeEncryptDecrypt` (from `develop`, `4613951`)
**Source of truth:** `hkdfguard-dotnet` at `6d6fdbe`:
[native-integration-v1](../../../hkdfguard-dotnet/docs/specs/native-integration-v1.md) ("spec §n" below),
[pipeline-names-and-template-escapes-v1](../../../hkdfguard-dotnet/docs/specs/pipeline-names-and-template-escapes-v1.md)
("names §n"), [security-review-findings](../../../hkdfguard-dotnet/docs/security-review-findings.md) and
the 0.9.4 [release notes](../../../hkdfguard-dotnet/docs/release-notes.md).

## Status (2026-12-22)

Every step (0-5) and every §7 item, the optional ones included, is done and committed on
`feature/AddNativeEncryptDecrypt`. The full suite on macOS with native library 0.9.4: 2402 tests,
2385 pass, 0 fail, 17 skipped. What is left is not code:

- **Release (step 5, §8).**
  - Publish `@runsecure/hkdfguard-native` for the first time, staged. Run
    `scripts/configure-trusted-publishing.sh` for it, and for `native-interop` and
    `cryptoprovider-managed` if npm treats the renamed packages as new names.
  - After publish, `npm deprecate` the four `keywrapping-*` cloud packages, `keywrapping-native-v1`
    and `cryptoprovider-aesgcm256`, pointing to the delivery how-to or the new name.
  - Release 0.9.4 alongside the native 0.9.4 packages.
- **GitHub settings (§7 item 10),** to check by hand: the `v*` tag ruleset, and required reviewers
  on the `release` environment.
- **Other hosts.** Nothing has run off macOS yet:
  - Linux: the native runtime and protected-secret round trips, and the strict environment decoding.
  - Linux arm64: the arm64 loader fix (tested only against sample listings).
  - Windows: the native runtime.
  - The opt-in suites: the policy-gated tests in `integration/src/native-policy.test.ts`, opt-in
    hardening, and `HKDFGUARD_TEST_KEY_FILE_ROOTS=1` on each platform.
- **Corpus (N4).** `corpus-node-0.9.2.json` was copied, unchanged, beside
  `corpus-dotnet-0.9.2.json` in `hkdfguard-dotnet`
  (`test/HkdfGuard.DataEncryptionKey.Test/Compatibility/`), uncommitted there. .NET's
  `CompatibilityCorpusTests` reads only its own file, so the Node values aren't checked by .NET until
  that test reads every corpus in the folder.
- **Maintainer TODOs** in the docs (search for "TODO (maintainer)"): download locations and file
  names in `docs/getting-started.md`, the published package names, the keychain steps in
  `docs/how-to/use-certificate-options.md`, and the CLI options in `docs/reference/cli.md`.

§1 and §2 below describe the tree when the plan was written; each step's status says what was done.

## 1. Where things stand

| | .NET | Node |
|---|---|---|
| Version | 0.9.4 (pre-release) | 0.9.2 |
| Key handling | Native library encrypts and decrypts; DEK never in managed memory on a host | `KeyWrapper` reveals the DEK into JS memory; `cryptoprovider-aesgcm256` does the AEAD with a refresh loop |
| Cloud KMS wrappers | Deleted | `keywrapping-awskms`, `-azurekeyvault`, `-googlekms`, `-hashicorpvault` |
| Algorithms | AES-256-GCM and ChaCha20-Poly1305, per key | AES-256-GCM only |
| Ciphertext in memory | Value form: canonical base64 ASCII bytes (D6a) | Raw `nonce ‖ ct ‖ tag` |
| Certificate passwords | `NativeSecretSource` (`hkdfguard protect` files, Linux) | Any `ProtectedReadOnlyCache` (no systemd source to remove) |
| Pipeline names / template escapes (L7, L8) | Done | Was ported but uncommitted. It is **not on this branch** (see §6). Since recovered in step 0 |
| Security findings M3, L1-L15, minor notes | Fixed | See §7 |

There are 34 dotnet commits since Node's last sync (`de19ea6` Bump/0.9.2 → `6d6fdbe`). No other port
(Go, Java, Python) has started the native-integration spec, so Node is the first. Expect to feed
spec ambiguities back to .NET.

## 2. Decisions to make before starting

| # | Question | Recommendation |
|---|---|---|
| N1 | Should native encrypt/decrypt be synchronous? `DataEncryptionKey`, `DataProtector` and every cache are synchronous today. A call that has to reopen a session (idle eviction, key file change) does a TPM open, tens to hundreds of ms, which blocks the event loop. | **Keep encrypt/decrypt synchronous** (a sync addon call), matching .NET's blocking behaviour (spec §6.3 "Blocking") and today's API. Document the stall, and tell operators to keep `idle_seconds` above the app's quiet periods. Session open (the §6.2 probe), `generate_and_wrap_dek` and `wrapped_key_release` run as async addon work. Going async everywhere would break every cache and protector API. |
| N2 | Package layout | Mirror .NET: rename `keywrapping-native-v1` → **`@runsecure/hkdfguard-native-interop`** (the addon, loaders, `HkdfGuardNative` façade, `NativeStatus`, capabilities, hardening). Add **`@runsecure/hkdfguard-native`** (`NativeCryptoProviderFactory`, `NativeCryptoProvider`, `NativeSecretSource`). Expose only the D2 surface through `package.json` `exports`; loaders and the raw addon stay unexported. |
| N3 | `cryptoprovider-aesgcm256` → **`@runsecure/hkdfguard-cryptoprovider-managed`**, as in .NET | Rename. At release, `npm deprecate` the old name and the four `keywrapping-*` packages with a pointer to the delivery how-to. |
| N4 | Compatibility corpus (spec §14.3) | Generate `corpus-node-0.9.2.json` from **the current code, before any change** (step 0). Commit it, never edit it, delete the generator. Offer it to `hkdfguard-dotnet` beside `corpus-dotnet-0.9.2.json`, and read the .NET corpus in Node's tests too. **Done:** generated in step 0, and Node reads both. Copied to `hkdfguard-dotnet` on 2026-12-22, uncommitted there. |
| N5 | The L7/L8 work missing from this branch | Recover it if it's still somewhere (another clone or an editor's local history). Otherwise redo it from names §7 as step 1 (§6). |

## 3. Node-specific technical notes

- **Strict base64.** `Buffer.from(s, 'base64')` accepts missing padding, whitespace and the URL
  alphabet, and ignores non-zero trailing bits. `DefaultFormatProvider.parse` needs its own
  canonical check (alphabet, length % 4, padding, zero unused bits) to throw on what native §3.4
  calls malformed (spec §8.3).
- **ChaCha20-Poly1305** is `createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 })`.
  Check `getCiphers()` when a managed session is created and throw `UnsupportedPlatformError`
  there (spec §7.4).
- **`K_chacha`** (spec §7.3): SP 800-108 counter-mode HMAC-SHA256 with one block, so
  `HMAC-SHA256(dek, 00000001 ‖ "hkdfguard-aead-v1" ‖ 00 ‖ 02 ‖ 00000100)`, 27 bytes of input.
  Test it against `chachapoly_key` in the vectors before anything uses it.
- **"Pinned" memory.** JS can't pin. Keep today's rule: an unpooled `Buffer.alloc` that is wiped on
  close. Native ephemeral payloads get the same treatment.
- **Process-wide algorithm map** (spec §7.2): a module-level `Map<string, AeadAlgorithm>` in `native`,
  keyed `service + '\0' + fullPath`.
- **Full paths** (D4): use `path.resolve()`, on the string alone. No `fs` call ever touches a key file
  path (D13). Add an architecture test that scans `dek`, `native` and `options` sources for `fs`
  use on key file paths.
- **Early rotation** (spec §8.3): start `rotateEphemeral()` with `setImmediate`, never inside the
  failing `encrypt`. Keep a single in-flight flag and a one-minute minimum gap (test-settable).
- **Rotation callbacks held weakly**: `WeakRef` plus `FinalizationRegistry`, as .NET's weak list does.
- **Value buffers**: `GetValueBufferLength(n) = 4*ceil((n+28)/3) + 1` (the NUL).
  `GetMaxPlaintextLength(m) = max(0, m/4*3 − 28)`.

## 4. Order of work

Follows spec §17. Each step builds and passes `npm test`. The native integration suite runs on a
provisioned host at every step that touches native code.

### Step 0. Baseline

**Status (2026-12-21): done, committed.**
- L7/L8: recovered from the saved source diff, and its tests and docs rewritten. 18 writer tests
  and 2 resolver tests fail without the source change.
- Corpus: `packages/dek/src/compatibility/corpus-node-0.9.2.json` (25 entries; now in
  `packages/dek/testdata/compatibility/`) was generated at
  `4613951` and the generator deleted. `corpus-dotnet-0.9.2.json` was copied beside it. Both read
  back in `compatibility.test.ts` (102 tests).
- Vectors: `packages/cryptoprovider-aesgcm256/src/vectors/` (native-linux `e36006e`).
- Full suite: 2579 pass. Seven native end-to-end tests fail on a host with native library 0.9.4,
  with status -40: they write key files outside the key-file roots. Step 2 fixes them.

1. Recover or redo L7/L8 (§6), and commit it on its own.
2. Generate and commit `packages/dek/src/compatibility/corpus-node-0.9.2.json` from the unchanged code
   (N4): fixed DEK, lengths 0 through the format limit, through `DataProtector`, each cache's
   purpose, and `AesGcmPipelineDataProtector`, with names and AADs. Then delete the generator.
3. Copy `aead-sessions-v1-vectors.json` from `hkdfguard-native-linux` into the managed provider's
   tests, with a note naming its source commit.

### Step 1. Abstractions, managed keys and the ring (spec §7, §8.1-§8.4, §12)

**Status (2026-12-21): done, committed.**
- Full suite: 2186 pass, 0 fail, 8 skipped. The native end-to-end tests in `packages/integration`
  are one skipped placeholder until step 2 rewrites them, and `testservice.ts` is gone.
- `NativeKeyWrapperV1` stays in native-interop for now: internal (not exported) and no longer a
  `KeyWrapper`. Step 2 replaces it.
- `quietly` stays in cryptoprovider-managed; the session uses it for span and log calls.
- Node has no `HasFormatMarker`: encryptedconfig parses every value, so that item does not apply.
- M3 needed no new hook: the store already expires entries under retired keys (§7).
- `ProtectedCache` re-encrypts its entries on rotation, and the store still treats an entry
  under a retired key as missing (where .NET throws on a ring that does not notify).
- `scripts/check.sh`, `build.yml` and `release.yml` name the renamed packages. These docs still
  describe key wrappers, and step 5 rewrites them: README.md, docs/README.md,
  docs/getting-started.md, docs/reference/cli.md, docs/how-to/use-hashicorp-vault-client.md and
  packages/integration-hashicorpvault/README.md.

- **abstractions**: add `AeadAlgorithm` (`Aes256Gcm = 1`, `ChaCha20Poly1305 = 2`) and
  `EphemeralKeyStorage`. Rewrite `CryptoProvider` in value form: `algorithm`,
  `encrypt(plaintext, aad, value)`, `decrypt(value, aad, result)`, `valueBufferLength`,
  `maxPlaintextLength`, `close()`. Rewrite `CryptoProviderFactory` as `openKeyFile`,
  `createNativeEphemeral` and `createEphemeral`. `DataEncryptionKey` gains `algorithm` and a
  buffer overload. `EncryptedFormatProvider.format(keyVersion, value)`. `KeyRing.addRotationCallback`.
  **Delete** `KeyWrapper`, `KeyFileContents`, `CryptoProviderOptions`, `RefreshFailurePolicy` and
  `MAX_ALLOWED_REFRESH_FAILURES`.
- **cryptoprovider-managed** (renamed): one AEAD session base with AES-GCM and ChaCha sessions,
  `K_chacha`, `EncryptionBudget` (it checks the result size before spending budget),
  `InMemoryCryptoProvider` with strict base64 into scratch that is zeroed after each call, and a
  `ManagedCryptoProviderFactory`. Delete the wrapper-backed provider, its refresh loop and `quietly`.
- **dek**:
  - `DataEncryptionKey`: drop `EncryptionDeadline`; report limits to the ring.
  - `buildKeyRing`:
    - add `algorithm`, `ephemeralKeyStorage`, and per-key algorithm (`keyFiles` values become
      `string | { path, algorithm? }`, `ephemeralKeys` entries become `number | { version, algorithm? }`);
    - remove `keyWrapper`, `keyRefreshInterval`, `refreshFailurePolicy` and `keyFileMaxAgeDays`;
    - require `serviceName` when there are key files or native ephemeral keys;
    - refuse the same full path at two versions;
    - add early rotation and rotation callbacks.
  - `DefaultFormatProvider`: strict canonical parse, and `hasFormatMarker` ignores leading
    whitespace and a BOM.
  - `DataProtector`: value form.
  - `options.ts`: the same additions and removals for the JSON options (`Algorithm`,
    `EphemeralKeyStorage`, `KeyFiles[].Algorithm`).
- **cache**: `KeyTrackingValue.value` holds the value form, with bounds from `maxPlaintextLength`.
  Add the M3 eviction hook, and `ProtectedCache` re-encryption on rotation (§7).
- **diagnostics**: rename the activity source and spans to `crypto_provider_managed.*`, and add the
  `hkdfguard.algorithm` and `hkdfguard.trigger` attributes. Add `EphemeralKeyRotationStarted`
  (event 14) and events 15-19. Remove the refresh-loop events and the key file age events 11 and 12,
  which are not reused.
- **Delete now**: `keywrapping-awskms`, `keywrapping-azurekeyvault`, `keywrapping-googlekms`,
  `keywrapping-hashicorpvault`, and `TrustedKeyFile` in `securefile`. Also delete the
  `use-*-kms`/`use-hashicorp-vault-transit`/`use-azure-key-vault` how-tos, the four KMS
  `run-*-integration-tests` how-tos and `scripts/provision-vault-transit-test-key.sh`. Remove them
  from the root `workspaces` and from `tsconfig.json` references.
- **native-interop** (renamed, partial): add `NativeStatus.FileOutsideRoots` (-40) and the -112..-120
  statuses with their descriptions.
- **test-support**: replace the fake key wrappers with a fake `CryptoProviderFactory`.

Tests (spec §14.2-§14.3, unit level):
- vectors, KDF and the invalid vectors;
- format round trip and non-canonical rejection;
- the Node and .NET corpora read back through every cache;
- builder: full paths, defaults and overrides, duplicate path, mixed AES v1 and ChaCha v2;
- early rotation: one per burst, the gap, a superseded version, key files never rotate, a ring
  without a schedule still rotates early;
- rotation callbacks;
- plaintext zeroing on every path.

### Step 2. Native runtime (spec §5, §6, §8.5, §11, §12)

**Status (2026-12-21): done, committed.**
- Full suite on macOS with native library 0.9.4: 2317 tests, 2305 pass, 0 fail, 12 skipped. The
  skipped tests need Linux or Windows, opt-in hardening, `HKDFGUARD_TEST_KEY_FILE_ROOTS=1`, or a
  changed policy (the three in `integration/src/native-policy.test.ts`). With
  `HKDFGUARD_TEST_KEY_FILE_ROOTS=1`, the outside-roots tests pass here too. Not yet run on Linux or
  Windows.
- native-interop: `NativeKeyWrapperV1`, `DEK_LENGTH`, `MAX_WRAPPED_KEY_BYTES`,
  `WRAPPED_DEK_LENGTHS`, `openKeyFile` and `KmsLibrary` are gone.
  - `HkdfGuardNative` is the façade, over a `NativeBinding` (`binding.ts`) that holds the rules:
    argument checks, overlap refusal, missing capability → `Status.notSupported`, output wiped on
    any status but OK, and `NativeContractError` for an out-of-range `written`.
  - The minimum library version is 0.9.4 on every platform, and the probe export is
    `hkdfguard_encrypt`.
- native (`@runsecure/hkdfguard-native`): `NativeCryptoProviderFactory`, `NativeCryptoProvider`
  and `NativeKeyError`.
  - §11 maps onto Node classes:
    - file statuses while opening → `KeyFileRefusedError` (ENOENT, EACCES,
      ERR_HKDFGUARD_INVALID_KEY_FILE, EIO); during a call → `NativeKeyError`, with that error as
      its `cause`;
    - `sessionSuspended` → `KeyAccessSuspendedError`;
    - `encryptionLimitReached` and `keyRotationRequired` → `EncryptionLimitReachedError`;
    - `ciphertextAuthFailed` → `AuthenticationFailedError`;
    - `algorithmUnsupported` while opening, and `notSupported` → `UnsupportedPlatformError`;
    - everything else → `NativeKeyError` (`ERR_HKDFGUARD_NATIVE_KEY`, with `status`).
  - Opening a key file under the other algorithm throws `InvalidArgumentError`
    `ERR_HKDFGUARD_ALGORITHM_CONFLICT` (.NET: `InvalidOperationException`).
  - `close()` returns the release promise: the release runs off the event loop.
  - Unit tests run against a fake `NativeAead`. `architecture.test.ts` refuses any `fs` import
    in dek's and native's shipped sources (D13).
- Test hosts: the Linux and Windows provisioning scripts are the .NET scripts, adapted. They now
  create `<root>/<user>-tests` and provision `<service>.other` (Linux). The Linux marker keeps
  its old cross-port text.
- Integration (`packages/integration`): `nativehost.ts`, `native-keyfiles.test.ts`,
  `native-ephemeral.test.ts`, `pipeline-to-host.test.ts` and `native-policy.test.ts` replace the
  skipped placeholder.
  - Pipeline to host goes through `EncryptedConfigurationReader` for now. Step 3 adds the
    `SecretPipelineWriter` and `FilePerSecretCache` path.
  - Removed with the key wrapper: the wrap/unwrap tests and the `kekExists` test. The key-file and
    wrapped-key tests cover the same KEK paths through encrypt.
- Release: `@runsecure/hkdfguard-native` is new on npm. It needs its first staged publish and
  `scripts/configure-trusted-publishing.sh` before the release workflow can publish it.

- **native-interop C addon** (`native/hkdfguard_native.c`):
  - remove `wrapDek`, `unwrapDek`, `openFile` and `kekExists`;
  - bind `hkdfguard_encrypt` and `hkdfguard_decrypt` (synchronous, per N1),
    `hkdfguard_generate_and_wrap_dek`, `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped`,
    `hkdfguard_wrapped_key_release`, `hkdfguard_open_secret_file` and `hkdfguard_unwrap_secret`;
  - make `bind()` return a **capability set** (`Aead`, `Secrets`, `Hardening`, `Wrapped`) instead of
    "every export required";
  - zero the output buffer on any status but OK (minor note);
  - leave the NUL handling to the library and check `written`.
- **native-interop TS**: an `HkdfGuardNative` façade with the §5.3 constants, `capabilities`,
  `libraryPath` and `libraryVersion`.
  - Calls into a missing group return `NotSupported` without calling native code.
  - Validate arguments before the call (no NUL, lengths).
  - A `written` out of range zeroes the output and throws.
  - `MinimumLibraryVersion` becomes **0.9.4** on macOS (`0x0904`) and Windows.
  - Rewrite the loaders' docs to the new rationale (spec §5.1 last paragraph). Keep every check and
    every loader test.
- **native** (new package):
  - `NativeCryptoProviderFactory`: validation; the `"HkdfGuard.Native:open"` empty-plaintext probe;
    the process-wide algorithm map; `createNativeEphemeral`, which generates off the event loop and
    then probes through `encryptWrapped`.
  - `NativeCryptoProvider`: the §6.3 steps, with the payload variant and `releaseWrappedKey` on close.
  - Map errors per the §11 table onto Node's existing error classes (`CryptographicError`,
    `AuthenticationTagMismatchError`, `EncryptionLimitReachedError`, `KeyFileError`,
    `UnsupportedPlatformError`, and so on). Each message names the service and file, never the
    payload.
  - Log once per provider for suspended, resumed, limit, rotation-required and expired.
- **Test hosts**:
  - Port `provision-linux-test-key.sh` (key root `/var/lib/hkdfguard/keys/<user>-tests`) and
    `provision-windows-test-key.ps1` (with the M4/L10 hardening already in .NET).
  - On macOS, use `~/.hkdfguard/node-tests`.
  - Move `test-support/keyfiles.ts` beneath the roots.
  - Gate the `FileOutsideRoots` test on `HKDFGUARD_TEST_KEY_FILE_ROOTS=1`.
- **Integration suite** (spec §14.4) in `packages/integration`, on Linux, macOS and Windows:
  - vectors through `hkdfguard wrap --dek-stdin`;
  - pipeline to host, end to end, for each algorithm;
  - tamper and missing-file cases;
  - native ephemeral rotation and release, checked with `max_wrapped_sessions = 1`;
  - `encrypt_max_age_seconds = 60`;
  - a key file from before 0.9.4 gets the "wrap it again" message.

### Step 3. Pipeline (spec §9)

**Status (2026-12-21): done, committed.**
- Full suite on macOS with native library 0.9.4: 2322 tests, 2310 pass, 0 fail, 12 skipped.
- `AesGcmPipelineDataProtector` is now `PipelineDataProtector`, the same name as the abstractions
  interface. The managed module imports the interface as `PipelineDataProtectorContract`. Tests
  that use both drop the type import, or alias it where a fake implements the interface. The
  compatibility corpora keep the old name: they record what wrote them.
- Tests (`pipeline.test.ts`, "spec §9.1"):
  - The package's exported surface is checked, and its exports map refuses a deep import.
  - The constructor ignores a DEK passed after its three arguments.
  - `keyBase64` and `writeDek` give the vectors' DEK, never their `K_chacha`.
  - A ChaCha20-Poly1305 value decrypts with Node's own cipher under the vectors' `K_chacha`.
  - `close` zeroes the DEK, the session key (`K_chacha`) and the base64 buffer. A new
    module-only hook, `pipelineSessionForTests`, reaches the session.
- Docs: the protector's TSDoc states the §9.1 rules, with an example that emits the `KeyFiles`
  entry. The four writer READMEs show the algorithm. The pipeline README has "Deliver the DEK":
  signed and plaintext delivery, key file roots, `ENVELOPE_REPLAYED`, and emitting
  `{ Version, Path, Algorithm }`.
- Pipeline to host (`integration/src/pipeline-to-host.test.ts`) now also writes secret files
  through a `SecretPipelineWriter` and reads them back through `FilePerSecretCache` over the
  native ring, under each algorithm.
- Fixed a step-2 flake in `native-interop/src/native.test.ts`. It flipped the character before
  `==`, whose low bits must be zero, so 1 run in 16 got "malformed" rather than "altered".

- `PipelineDataProtector` in `cryptoprovider-managed`, with
  `constructor(formatProvider, keyVersion, algorithm = Aes256Gcm)` and an `algorithm` getter.
  - There is no public way to supply a DEK. A test checks the exported surface.
  - `writeDek` and `keyAsBase64` give the **DEK**, never `K_chacha`. A test compares against an
    independent derivation.
  - Close zeroes the DEK, `K_chacha` and the base64 buffer.
- Update the writers' examples to show the algorithm. Write the "emit the `KeyFiles` entry" example
  (spec §9.3).

### Step 4. Certificate passwords (spec §10)

**Status (2026-12-21): done, committed.**
- Full suite on macOS with native library 0.9.4: 2344 tests, 2327 pass, 0 fail, 17 skipped. The
  five new skips are the Linux-only protected-secret round trips in
  `integration/src/native-secrets.test.ts`. They are not yet run on Linux.
- `NativeSecretSource(serviceName, files)` is in `native/src/secretsource.ts`. `files` is an object
  or a `Map`. `isValidSecretName` is exported too.
  - Node's `ProtectedReadOnlyCache` is bytes only, so `decrypt` follows .NET's byte overload: it
    copies the secret as it is, with no UTF-8 decoding. The certificate loader takes the password
    as bytes.
  - Missing names: `decrypt` resolves to 0 and `maxDecryptedLength` to `undefined`, as every Node
    cache reports one.
  - Off Linux it throws `UnsupportedPlatformError`, naming `CertificateOptions` `macOS` / `windows`
    ("MacOS" / "Windows" in configuration).
  - Errors use `mapSecretStatus`, beside `mapNativeStatus`.
- The fake library simulates protected-secret files. The unit tests (16) cover reading, no
  caching, ASCII-case name matching, zeroing on every path, the error mapping, contract checks
  and validation.
- On macOS the integration test checks that the real library refuses the source, with the
  certificate-store message.
- Docs: the options-certificate README shows `hkdfguard protect` and `NativeSecretSource` as the
  loader's password source on Linux (§10.2), and the loader's `passwords` doc names it.

- `NativeSecretSource` (in `native`) is a `ProtectedReadOnlyCache` over `{ name → full path }`.
  - Secret names are `[a-z0-9._-]{1,64}`.
  - Off Linux it throws `UnsupportedPlatformError`, naming the OS certificate stores.
  - It caches nothing. It decodes UTF-8 strictly and zeroes in `finally`.
  - It plugs into `options-certificate`'s loader as its password source.

### Step 5. Documentation and release (spec §15)

**Status (2026-12-21): done, committed.**
- Full suite on macOS with native library 0.9.4: 2344 tests, 2327 pass, 0 fail, 17 skipped (as in
  step 4). The main doc samples (delivery, host, ring, getting started, certificate password)
  type-check against the packages.
- New: `docs/how-to/deliver-a-dek.md`, `docs/how-to/protect-a-certificate-password.md` and
  `docs/release-notes.md` (0.9.4, with an "Upgrading from 0.9.2" list).
- Rewritten: `README.md` (key concepts, encryption budget, key rotation, packages, building a
  ring; the four KMS sections removed; native testing updated), `docs/getting-started.md` (native
  provider; Linux; key file roots per platform), `docs/README.md` and `docs/reference/cli.md`
  (ported from .NET; Node errors in the status tables; the old macOS keychain-modes section kept).
- Every required statement from spec §15 is in the README's key concepts and rotation sections,
  and in the delivery how-to.
- Stale-term sweep: done. What remains is deliberate: the migration notes, AWS's own
  `kms:Decrypt`, the cross-port Linux script marker, the corpora and vectors, a test that feeds the
  removed `KeyRefreshInterval`, and the CLI's `aesgcm256` algorithm name.
- `node scripts/set-version.mjs 0.9.4` and `npm install`; `scripts/release-tag.sh v0.9.4` passes.
- **Still to do at release:** the first staged publish of `@runsecure/hkdfguard-native` and
  `scripts/configure-trusted-publishing.sh` for it (and for the renamed `native-interop` and
  `cryptoprovider-managed` if npm treats them as new names); after publish, `npm deprecate` the
  four `keywrapping-*` cloud packages, `keywrapping-native-v1` and `cryptoprovider-aesgcm256`,
  pointing to `docs/how-to/deliver-a-dek.md` or the new name.
- §7 item 1 (arm64 loader): **done, committed.** `linuxParseListing` skips a line that is exactly
  `(0x<hex>)`, as .NET's `IsNamelessEntry` does. New tests: an Ubuntu arm64 listing (fails without
  the fix) and lines that only look like the entry (refused). Not yet run on an arm64 host. In
  the release notes.
- §7 items 2-7, and the optional items: done and committed after this step, with their release
  notes; see §7's status.

- New how-tos: `deliver-a-dek.md` (plaintext and signed `seal-dek` delivery, the key-file roots,
  the envelope replay rule, and "Name the secrets" from names §4) and
  `protect-a-certificate-password.md`.
- Update `README.md`, `docs/getting-started.md`, `docs/README.md`, `docs/reference/*` and every
  package README.
- Search for `KeyWrapper`, `keyWrapper`, `KMS`, `keyRefreshInterval`, `refreshFailurePolicy`,
  `keyFileMaxAgeDays` and `aesgcm256`, and update or delete every page that names them.
- Write the docs the spec says are required:
  - each consumer configures the algorithm that came with its key file;
  - a managed ephemeral key is protected only by process memory;
  - a copy of a native ephemeral payload still opens while the KEK exists;
  - keep `max_wrapped_sessions` above the process's total;
  - set rotation below `encrypt_max_age_seconds`;
  - replace a version's key file only together with its values;
  - L16: every registered version is trusted for every purpose.
- Add 0.9.4 release notes (the host requirements in the .NET notes apply unchanged).
- Run `scripts/set-version.mjs 0.9.4`, and `npm deprecate` the removed and renamed packages after
  publish.

## 5. What does not port

- `HkdfGuard.DependencyInjection` and `HkdfGuard.Options` DI (Node has none). `KeyRingBuilder`'s
  fluent API maps onto `buildKeyRing(config)` and the JSON options.
- `SystemdCredentials` (Node never had it).
- .NET-only fixes: `InternalsVisibleTo` (L14), the Dockerfile (L13), `stackalloc`, `SocketsHttpHandler`
  (L5 as stated), `Span<char>` partial writes. For the Node equivalents, see §7.
- Benchmarks: optional. If added, cover the native provider at 32 B, 1 KiB and 64 KiB for both
  algorithms. Done: `packages/integration/src/native-benchmark.ts`, a plain script (no benchmark
  library), over a key file and a native ephemeral key. The protector round trip is left out at
  64 KiB, whose value is over the format's 4096-character limit.

## 6. Pipeline names and template escapes (names spec)

**Status:** done in step 0, recovered from the saved source diff; see step 0.

Node's port of this was done (the findings doc records it as "Done, uncommitted, in Go, Java, Node
and Python"), but it isn't on `feature/AddNativeEncryptDecrypt` and there's no stash. A partial copy
of the source diff (README, `abstractions/interfaces.ts`, `pipeline/writer.ts`, `pipeline/index.ts`,
`resolvingcollection.ts`, but no tests, package READMEs or how-to) was saved during planning, and
may help. To finish it:

- `SecretPipelineWriter` refuses names under rules N1-N4, and `a/b`+`a#b` and `item`+`ITEM` within
  one list.
- `writeProtectedSecretFiles(folder, { replaceExisting = true })`, also on the `SecretPipelineWriter`
  interface. When false: a case-insensitive pre-check after creating the folder, then a no-replace
  final step. Use `fs.linkSync(tmp, final)` then unlink (`EEXIST` means refuse), or `copyFile` with
  `COPYFILE_EXCL`. Remove the temporary file on failure.
- Document that the remote `tar` replaces files: use `--keep-old-files` or an emptied folder.
- `ResolvingProtectedCacheCollection` resolves a template-source value that holds `$${` even with no
  other items. Node has no plain sources, so names §7.6's second case doesn't apply.
- Conformance tests: names §7, items 1-6. Each should fail without the change.

## 7. Security-review fixes to port

Audited against the Node tree at `4613951`. Most fixes are independent of the native work. Land them
on `develop` first (step "S" below), so they ship even if the native port slips. Item 11a is a
production bug today.

**To port:**

| Pri | .NET item | Node gap | Fix |
|---|---|---|---|
| 1 | Linux loader on arm64 | `keywrapping-native-v1/src/linuxpolicy.ts:370-393`: `trim()` turns glibc's arm64 `\t (0x…)` line into `(0x…)`, which has no `' (0x'`, so it is refused. This **likely refuses the native library on every arm64 Linux host**. Confirmed by reading; not yet run on arm64. | Skip exactly a line that is only `(0x<hex>)`. Add arm64 and malformed listing tests. |
| 2 | L6 and related (Vault errors) | `integration-hashicorpvault/src/client-options.ts:308-315` quotes the env var's value. `response.ts:231-233` quotes a non-Vault body in the message. `requestUrl` and `redirectLocation` (`client.ts:686`) keep the query, fragment and user info. | Name only the variable and the reason. When there's no Vault errors list, the message gives only the status, and the body stays in the raw bytes. Strip the query, fragment and user info. A test checks that a credentialed `VAULT_ADDR` appears nowhere in the error chain. |
| 3 | AWS/Azure response name | No check in `cache-awssecretsmanager`, `cache-azurekeyvault`, `pipeline-awssecretsmanager` or `pipeline-azurekeyvault`. | AWS: `Name === requested`. Azure: parse `id`, require `secrets/`, and compare ignoring case. On a mismatch, discard the sink values or wipe the encrypted values, then throw. |
| 4 | `SecretJsonBody` case | `cache/src/secretjson.ts:176,188-189`: a case variant of `SecretString`, `SecretBinary` or a path step is silently skipped. | Refuse a match that differs only in case with `InvalidSecretDataError`. |
| 5 | macOS loader revocation | `hkdfguard_native.c:601`: one `SecStaticCodeCheckValidity` call, with no revocation check. | Add a second pass with `kSecCSEnforceRevocationChecks`. A TS policy refuses only `errSecCertificateRevoked`, `errSecCSRevokedNotarization` and `CSSMERR_TP_CERT_REVOKED`; anything else soft-fails. |
| 6 | macOS ACLs in the native loader | `darwin.ts` and `macpolicy.ts` check owner and mode only. `TrustedFile` already reads ACLs (`securefile/native/hkdfguard_securefile.c:660-700`). | Reuse that ACL reader in the loader's addon. Refuse write-type allow entries for anyone but the install's owners, plus the admin groups on system directories. |
| 7 | Linux env strict decode | `linuxpolicy.ts:283,356` use a lossy `TextDecoder` over all of `/proc/self/environ`. | Split on NUL. Decode `LD_LIBRARY_PATH`, `LD_PRELOAD` and `LD_AUDIT` with `{ fatal: true }` and refuse on failure. Never decode other variables. |
| 8 | `ProtectedCache` across rotation | Node expires the value instead (`cache/src/cache.ts:43-49`). There's no rotation hook. | Part of step 1: `KeyRing.addRotationCallback` (held weakly, run synchronously before retirement), and `ProtectedCache` re-encrypts entries that are unchanged. Release-note the behaviour change. |
| 9 | L14 equivalent | Test hooks ship in `dist`, reachable by file path: `buildKeyRingForTests`, `pipelineForTests` (takes a raw key), `sessionKeyForTests` and others. | Document "no public API accepts a DEK; internals are no barrier". Optionally move hooks into `*.test-support.ts` (excluded from the package) and add a check that `dist` has no `*ForTests` exports. |
| 10 | M1/M2 release | `release.yml` checks the tag commit is on main, and `release-tag.sh` binds the name to the versions. There's no signed-tag verification, so the M1 attack doesn't apply as written. | Optional: assert `refs/tags/$TAG^{commit} == GITHUB_SHA`. Check by hand that the `v*` tag ruleset and required reviewers on the `release` environment are set. |

**Status:** items 1-7 are done, each with tests, and release-noted under 0.9.4's Fixes. Item 8 was
done in step 1. Items 5 and 6 were run against the installed signed library on macOS arm64; a
revoked signature couldn't be produced, so that refusal is tested through the policy only. Item 1
was checked against real arm64 listings in tests, not yet on an arm64 Linux host.

Optional parts:
- **Item 9.** The documentation was already done (README: no public API accepts a DEK; the hooks
  in `dist` are no barrier). The hooks stay where they are, since moving them would mean rewriting
  the module-private constructor hand-offs, for no gain against code already in the process.
  `native/src/architecture.test.ts` checks that every published package's `exports` map opens only
  `dist/**/index.js` entry points, and that none of them exports a `*ForTests` name. A planted
  export fails it.
- **Item 10.** `release.yml` refuses a run unless the checkout and `refs/tags/$TAG^{commit}` are
  both `GITHUB_SHA`, which catches a tag moved after the push. The `v*` tag ruleset and the
  `release` environment's required reviewers are still to be checked by hand in GitHub's settings.
- **Extra tests.** The M3 tests (a sibling key under a retired version, and concurrent refetch after
  retirement) are in `cache/src/remote.test.ts`. The fake library that writes output and then fails
  was already covered: `native-interop/src/binding.test.ts`, "zeroes the output on every status
  but OK", and the async rejection, which fills the output before throwing.

**Already in Node, or doesn't apply:**
- M3 remote-cache retirement: has it, through `cache/src/store.ts` expiry, single-flight refetch, and the resolver re-resolving.
- L2 Vault TLS through `TrustedFile`: has it.
- L1: N/A. `fs` is in-binary, and the addons link with `/DEPENDENTLOADFLAG:0x800`.
- L3/L4: N/A. OpenSSL contexts are used, never a keychain or CNG import.
- L5: N/A. Node builds its own agent and refuses `agent` together with `tls`.
- Thumbprint cap: N/A.
- Native failure zeroing: has it. Keep it when rewriting the addon.
- Partial plaintext and budget order: have them.
- Format marker: N/A. There's no plain-vs-protected sniffing.
- Google payload docs: has them.
- Localhost-to-loopback: has it, done differently (pinned to 127.0.0.1).

**Optional extra tests:** M3 with a sibling key under a retired version, and concurrent refetch; and a
fake library that writes output and then fails.

## 8. Suggested sequencing

1. **S (on `develop`, before the native work):** §7 items 1-7, then §6 (L7/L8). Release as 0.9.3 if
   arm64 hosts matter now. (As done: all of it landed on `feature/AddNativeEncryptDecrypt`, with no
   0.9.3, so these fixes ship in 0.9.4.)
2. Steps 0-5 of §4 on `feature/AddNativeEncryptDecrypt`, with §7 item 8 inside step 1 and item 9
   during step 5.
3. Release 0.9.4 alongside the native 0.9.4 packages. Host requirements are as in the .NET notes:
   library ≥ 0.9.4, key files re-wrapped, and key files beneath the roots.
