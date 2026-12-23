# Plan: remediate the 2026-12-22 security review

**Date:** 2026-12-22 · **Branch:** `feature/AddNativeEncryptDecrypt` (HEAD `e438a84`)
**Findings:** [security-review-2026-12-22.md](security-review-2026-12-22.md). Item IDs (M1, LM2, L5,
H13, …) refer to it. It was written at `9135227`; no source has changed since, so its line numbers
still hold.

## Status (2026-12-22)

Phase 1 is committed (`42186ba`): W2 (M1, L6), W3's LM1 in both places, W4's LM2, and W1's code.
Phase 0, the GitHub and npm settings, is still yours, and M2 rests on it. The new release workflow
is untested on GitHub: try it with a pre-release before 0.9.4.

Phase 2 is committed (`d0aba79`): W4's L1-L4, W5's L5 and L8, W3's L7, W7's L11, and W6's L13,
L14, L9 and L10, and W8's L12. What couldn't run here:
- L13 compiles for Linux, but a zero-size ACL can't be produced on mainline filesystems.
- L9 and L10's C compiles for Windows with mingw-w64, and their TypeScript wiring is tested with a
  fake add-on; neither has run on Windows.
- L12's script parses and its C# compiles as C# 5; it hasn't run on Windows.

Phase 3 is committed (`4eacbab`): W3 (H1, H2, H8, the D7 pins, H3's README, and the certificate
items of H14), W4 (H4, H5, H6, H7, and the Vault items of H14), W5 (H13), W7 (H10, the flags,
`SharedArrayBuffer`, `queue_call`, the `/proc/self/environ` note and the stale comments), W6 (the
securefile items of H14) and W8 (H12). Departures from the plan, and what couldn't run here:
- H4: "missing" also accepts a deleted KV v2 version's answer, which has no `errors` member (checked
  against a Vault 1.19 dev server); requiring `errors` alone would have broken it.
- H13's CRC32C: required with a non-empty payload. A version added without a checksum by an old
  client now fails to read; the integration-test how-to says so. Revisit if that bites.
- The provisioning script's marker keeps its old path: the other ports match it.
- Windows: the NCrypt algorithm-group check, the new `NEVER_TRUSTED` entries and the MSVC flags
  (`/Qspectre`, `/sdl`, `/CETCOMPAT`) compile with mingw or are tested with fakes, but haven't run on
  Windows. H12 ran in a Debian container, not on a TPM host.
- The OpenSSL interposition and `tctildr` questions were reasoned about, not tested; see H14.
- D6 (revocation) is recorded, not built. H9 was done in phase 1 (`42186ba`); its box is now ticked.

## 1. Summary

There are 2 medium findings, 2 low-to-medium, 14 low and 14 hardening groups. The fixes fall into
eight workstreams, each mostly one package. Two items can't be fixed in code alone:

- **M2's severity depends on GitHub and npm settings,** so those are checked first (W1, phase 0).
  The tag check added to `release.yml` in the port does **not** close M2: it lives in the same
  workflow file that the person pushing the tag controls.
- **M1 is a parity gap, not a new design.** .NET's `ResolvingProtectedCacheCollection` already has
  `Add` (plain: returned verbatim, never resolved) and `AddTemplateSource`. The port plan's
  "Node has no plain sources" set this aside. Porting that split is the fix.

Several fixes need a host this machine isn't: Windows (L9, L10, L12, the Windows items of H14) and
a real macOS keychain (H14). Those are planned so the code can land here and be verified there.

## 2. Decisions

Recommendations first. These change behaviour or diverge from another implementation.

| # | Question | Recommendation |
|---|---|---|
| D1 | M1: how sources opt in to templates | As .NET: `add(source)` becomes plain, and a new `addTemplateSource(source)` resolves. Existing callers that rely on templates must switch, so it's a breaking change. 0.9.4 isn't released, so it goes in its notes. |
| D2 | M2: how far to restructure the release | Settings now (tag ruleset, required reviewers with self-approval blocked, no admin bypass). Then move publishing to `workflow_dispatch` from `main`, with the `release` environment bound to `main`, so the OIDC claim can only come from branch-protected code. The workflow creates the tag. |
| D3 | L1: keep vault-client-go's retry parity? | No. Retry POST, PUT and DELETE only when the request provably never reached Vault (connect errors, 412, 429, 503 sealed or standby), and never retry `sys/wrapping/unwrap`. Document the difference from vault-client-go, and offer it to the other ports. |
| D4 | H5: `VAULT_SKIP_VERIFY` and `VAULT_CACERT_BYTES` from the environment alone | Require an explicit `allowInsecureFromEnvironment` option for `VAULT_SKIP_VERIFY`, and keep the warning. Leave `VAULT_CACERT_BYTES` as is: it narrows trust, it doesn't widen it. |
| D5 | H3: trust-only PKCS#12 with no password | Correct the README, not the behaviour: a trust-only bag with no password is a legitimate input. Say plainly that it has no integrity check, and that the file's location checks are then what protect it. |
| D6 | H14: revocation fails open | Keep failing open by default, as .NET does. Add an opt-in `requireRevocationCheck` later, only if asked for. Record the decision and don't build it now. |
| D7 | H14: certificate store issuer or thumbprint pins | **Decided (2026-12-22): add them,** both optional. When given, a store certificate must also match the configured issuer DN and/or thumbprint; when absent, selection is by subject as today. In W3. |
| D8 | H13: refuse `\\?\` and `\\.\` key-file paths | Refuse both in `isFullyQualified` on Windows. The native library's acceptance doesn't matter: Node refusing first is enough. |

## 3. Workstreams

Each has its findings, its approach, the tests that must fail before the fix, and where it has to
be verified. Sizes: S is under half a day, M is about a day, L is more.

### W1. Release and supply chain (M2, H9, H11, part of H14)

**Phase 0, settings (maintainer, before any release; no code):**
- The "Needs checking outside the repo" list, all six:
  - `release` environment: required reviewers, self-review prevented, branch or tag rule, admin
    bypass off.
  - A tag ruleset on `v*`: create, update and delete restricted to release managers.
  - No `NPM_TOKEN` secret anywhere, and the old automation token revoked.
  - Each package's trusted-publisher record, with "disallow tokens" set.
  - The `@runsecure` scope's owners and 2FA.
  - `npm audit --omit=dev` and `npm pack --dry-run` under Node 22 and npm 10.
- The tag ruleset also stops re-tagging the old `f878df0`…`e25f5e0` commits (M2 related).

**Code (M, D2):**
- `release.yml` (see the sketch after this list):
  - Trigger on `workflow_dispatch` with a version input, run only from `main` (`github.ref`
    checked, and the environment's deployment-branch rule set to `main`).
  - Create and push the tag from the workflow, after the version checks.
  - Keep the tag-push trigger only if it's needed, and then as a no-op that tells you to use the
    dispatch.
- H9:
  - Split build and pack into a job without `id-token: write` or `attestations: write`.
  - Attest and publish in a job that downloads the artifact and verifies each tarball's `.sha256`
    before `npm publish`.
  - Drop the add-on compile from the pack path.
  - Install npm from its registry tarball, with its integrity checked.
- Refuse to move `latest` below the registry's current `latest` (M2 related).
- `scripts/configure-trusted-publishing.sh`: remove the stale `NPM_TOKEN` comment (M2 related).
- H11: narrow `native-interop`'s `"files"` to `scripts/build-addon.js`, so the provisioning
  scripts don't ship.
- H14: derive `scripts/check.sh`'s package list the way `release.yml` does (every non-private
  workspace).

A minimal sketch of the dispatch-only release gate:

```yaml
on:
  workflow_dispatch:
    inputs:
      version: { required: true }
jobs:
  version:
    if: github.ref == 'refs/heads/main'
```

**Tests:**
- A dry run of the new workflow on a fork, or with `act`. Dispatch from a branch other than `main`
  must be refused.
- `npm pack --dry-run` of `native-interop` must show no provisioning scripts.

**Verify:** a staged pre-release (`v0.9.5-rc.1` or similar) published through the new path.

### W2. Configuration resolver (M1, L6) · M

- **M1 (D1):** port .NET's split.
  - Add `addTemplateSource`, and keep a `#templateSources` set beside `#sources`.
  - `#locate` scans for items only when the value's source is a template source. Any other value
    is answered verbatim, `$${` included.
  - Both kinds still answer names and supply items.
  - Port .NET's class and method docs, which state the trust rule.
  - Update `docs/how-to/resolve-configuration-templates.md`. The "never becomes a string" claim
    then holds for plain sources, so say it holds for those only.
- **L6:**
  - `invalidate` drops every cached spelling that folds to the same match key.
  - Cap cached spellings per folded name at 8, as `FilePerSecretCache` does with
    `MAX_CACHED_SPELLINGS`.
- **Tests:**
  - A plain source holding `Xy${other}Zq` is returned byte for byte, and no lookup of `other`
    reaches any source. This is the review's test.
  - A plain value's `$${` is kept.
  - A template source still resolves from a plain one.
  - `invalidate('conn')` drops `CONN`.
  - A ninth spelling isn't cached.
- **Release notes:** breaking — `add` no longer resolves templates.

### W3. Certificate parsing (LM1, L7, H1, H2, H3, H8, certificate items of H14) · M–L

- **LM1, both places:**
  - In `options-certificate/src/x509.ts`, never hand raw DER to `X509Certificate`. Wrap it as PEM,
    then require `x509.raw.equals(copy)` and refuse otherwise.
  - Apply the same fix in `integration-hashicorpvault/src/tls.ts` `toCertificate`.
- **L7:** compute `attributesOf(items[2])` before decrypting the key, in both key-bag branches.
- **H1:**
  - Charge the budget `ceil(length / u) × iterations`.
  - Lower the per-derivation cap to about 600k.
  - Correct the "can't take minutes" comment.
- **H2:** `sequence()` stops reading at `maximum + 1` children, and `children` gets a per-container
  element cap.
- **H3 (D5):** correct `options-certificate/README.md`.
- **H8:** in `dn.ts`:
  - fold ASCII only;
  - decode UTF-8 with `fatal: true`;
  - range-check UniversalString code points, so a bad one throws `DerError`, not `RangeError`.
- **H14:**
  - A minimum PKCS#12 iteration count (refuse a MAC count of 1; 1000 is a reasonable floor).
  - `checkProviderKeyFile` becomes an allow-list.
  - On Windows, check `NCRYPT_ALGORITHM_GROUP_PROPERTY` against the padding before an RSA signature.
- **D7, optional store pins:**
  - New optional `Issuer` (a DN, matched as `Subject` is) and `Thumbprint` (SHA-256 of the DER,
    hex, separators and case ignored; SHA-1 too only if the other ports use it) options.
  - When set, a store certificate must match every pin given, as well as the subject. With none
    set, selection is unchanged.
  - Validated with the other options. A malformed thumbprint is refused at load, never ignored.
  - Docs: `docs/how-to/use-certificate-options.md` and the package README.
- **Tests:**
  - A certificate with a PEM block inside an extension's OCTET STRING is refused, by both callers.
    Build it with a throwaway `openssl` CA in the test, or add it to `testdata`.
  - A malformed key-bag attribute wipes the decrypted key (spy on the buffer).
  - A 24-byte SHA-1 key is charged 2× the iterations, and a cost over the cap is refused before any
    hashing.
  - A 1 MiB file of two-byte elements is refused quickly, with bounded heap.
  - `apı.example.com` doesn't match `api.example.com`.
  - A store certificate with the right subject but another issuer or thumbprint is refused when that
    pin is set, and found when no pin is set.
- **Verify on Windows:** the NCrypt padding check.

### W4. Vault client (LM2, L1, L2, L3, L4, H4, H5, H6, H7, Vault items of H14) · L

- **LM2:**
  - In `scripts/generate-vault-client.mjs`, mark multi-segment parameters (KV and cubbyhole
    `path`) apart from single-segment ones.
  - Single-segment parameters refuse `/` (and so `%2F`), and so does `mountPath`, unless nested
    mounts are meant to be supported (decide when implementing).
  - Regenerate the client.
  - Document that names passed to the client must be validated.
- **L1 (D3):**
  - A method-aware default retry policy.
  - Never retry `sys/wrapping/unwrap`.
  - Update the how-to's "retried as vault-client-go retries them".
- **L2:**
  - Make `rawResponseBytes` non-enumerable.
  - Add a `toJSON()` that leaves out `rawResponseBytes` and caps `errors`.
  - Cap the copy's size.
- **L3:** copy and freeze the validated options in the constructor, and have `options` return the
  frozen copy.
- **L4:**
  - Record an `X-Vault-Index` only if `VaultReplicationState.parse` accepts it, and only from a 2xx
    response of the configured origin (never a redirect target).
  - Drop cached states after repeated 412s.
- **H4:** in `cache-hashicorpvault` and `pipeline-hashicorpvault`:
  - a 404 is "missing" only when `errors` is present and empty and there are no `warnings`;
  - anything else is a failure.
- **H5 (D4):** an `allowInsecureFromEnvironment` opt-in for `VAULT_SKIP_VERIFY`.
- **H6:**
  - Validate and clamp `retryMax` (from options and `VAULT_MAX_RETRIES`).
  - Refuse a zero `requestTimeoutMs` together with unlimited retries.
- **H7:** add a `redirectHosts` allow-list (default: the configured host only) when
  `followRedirects` is on.
- **H14:**
  - Argument errors describe a value by its length instead of quoting it (`sender.ts`).
  - Cap the length in `StaticVaultToken.protect`.
  - Fix the generator's `constructor` property check.
- **Tests:**
  - `transitCreateKey('victim/rotate')` is refused before sending, and a KV `path` with `/` still
    works.
  - A dropped connection after a POST doesn't retry, and an unwrap is never retried.
  - `JSON.stringify(error)` has no body.
  - Mutating `options.followRedirects` after construction changes nothing.
  - A bogus or non-2xx `X-Vault-Index` isn't echoed.
  - A gateway 404 `{"message":…}` and a 404 with warnings are failures.
  - A `NaN` `VAULT_MAX_RETRIES` is refused.
  - A redirect to another host is refused unless allowed.
- **Cross-port:** check whether .NET, Go, Java and Python share LM2 and L1 (vault-client-go does),
  and record the result in .NET's findings.

### W5. Key ring and crypto core (L5, L8, H13) · M

- **L5:**
  - Take `now` when the rotation timer fires, before key creation, so `supersededAt` and the next
    comparison share a clock.
  - Better, schedule an unref'd one-shot retirement at `supersededAt + retentionMs`, clamped to
    2³¹−1 ms. That also enforces retention with rotation disabled.
  - Correct the doc comment and the README's `max_wrapped_sessions` sizing rule.
- **L8:** describe a refused path by its type and length, never quoting it.
- **H13, each a few lines with a test:**
  - Validate `keyVersion` as an int32 in `PipelineDataProtector` and in
    `DefaultFormatProvider.format`.
  - `withSpan` returns the operation's own result, not the tracer's.
  - Normalise key-file paths before the "same key file" and "one DEK, one algorithm" guards, and
    refuse `\\?\` and `\\.\` (D8).
  - `decrypt` wipes `result` in a catch, in the managed and native providers.
  - `NativeCryptoProvider.encrypt` gets the same plaintext and value overlap check as the managed
    session.
  - `keyFiles` keys must match `/^-?\d+$/`.
  - `ProtectedCache.#write` zeroes the plaintext in a `finally`.
  - Pipeline `prepareFolder` checks every component and refuses group-writable folders.
  - Require Google's CRC32C in the cache and the writer.
  - Add `COM0` and `LPT0` to the Windows device-name filter.
- **Tests:**
  - L5: with a fake clock where the second key creation is faster than the first, the superseded
    key is retired at the first rotation after retention.
  - One test per H13 item.

### W6. Trusted files (L9, L10, L13, L14, securefile items of H14) · L, Windows-heavy

- **L13:** treat an xattr size of 0 as malformed, and refuse `got > size`. Small, and verifiable
  here.
- **L14:**
  - Add 9p (`0x01021997`), vboxsf and in-kernel kAFS (`0x6B414653`) to `NETWORK_FILESYSTEMS`.
  - Note the allow-list alternative as a follow-up.
- **H14 (Unix):**
  - Refuse macOS volumes mounted with `MNT_IGNORE_OWNERSHIP`.
  - Free `acl_t` on `extended_acl`'s error paths.
- **L10 (Windows):**
  - Verify the folders top-down (owner, DACL, not a reparse point) before opening.
  - Open with `FILE_FLAG_OPEN_REPARSE_POINT`, and refuse a handle that is a reparse point.
  - Pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
  - Keep the post-open final-path check.
  - Correct the claim in `windows.ts:11-12`.
- **L9 (Windows):**
  - Run the open in `napi_async_work` for the async API.
  - Memoise the oplock-timeout `EBUSY` for a short back-off in both caches.
  - Document that a trusted file's read ACL should be limited.
- **H14 (Windows):**
  - Add the missing class-wide SIDs to `NEVER_TRUSTED`.
  - Check `wide_arg`'s second conversion.
- **Tests:**
  - L13 with a fake `lgetxattr` result, if the add-on can be fed one; otherwise by review.
  - L14's filesystem magic numbers in the policy table test.
  - On Windows: a symlink and a junction to `\\host\share` on the path are refused with no SMB
    connection; an oplock holder doesn't stall the event loop.
- **Verify on:** Windows (most of this), Linux and macOS (L13, L14, `MNT_IGNORE_OWNERSHIP`).

### W7. Native loader and add-ons (L11, H10, loader items of H14) · M

- **L11:**
  - Refuse any bare-name `LD_AUDIT` entry. Simplest: refuse `LD_AUDIT` whenever it is set, as
    `DYLD_INSERT_LIBRARIES` is on macOS.
  - Change `linuxpolicy.test.ts:183`, which currently accepts one.
- **H10:**
  - Tag every external with `napi_type_tag_object` and check it with `napi_check_object_type_tag`.
  - This covers all three add-ons: native-interop, securefile and options-certificate.
- **H14:**
  - Reject (or copy) `SharedArrayBuffer`-backed views in `binding.ts`'s `checkCall`.
  - `binding.gyp` flags, in all three add-ons:
    - Windows: `/Qspectre`, `/CETCOMPAT`, `/sdl`.
    - Linux arm64: `-mbranch-protection=standard`.
    - macOS: `-D_FORTIFY_SOURCE`.
    - All platforms: `-Wformat -Wformat-security`.
    - Stop forcing `_FORTIFY_SOURCE=2` over a distro's 3.
  - Check the unchecked statuses in `queue_call`.
  - Document the `/proc/self/environ` after-`hardenProcess()` limitation in `hardening.ts` and the
    README.
  - Fix stale comments: the securefile C header's `trustedkeyfile.ts`, and `keywrapping-native-v1`
    in `provision-linux-test-key.sh`.
- **Investigate, don't fix yet:**
  - Whether Node's exported OpenSSL symbols interpose on `libtss2-esys`'s libcrypto (Linux).
  - Whether `tctildr`'s later TCTI loads need a closure walk.
  - Record the result in the review document.
- **Tests:**
  - L11: `LD_AUDIT=libaudit.so` is refused.
  - H10: a foreign external (another add-on's, or one made in a test add-on) is refused with a
    `TypeError`.
  - A `SharedArrayBuffer` input is refused.
- **Verify on:** Linux (L11, arm64 flags), Windows (MSVC flags), macOS.

### W8. Provisioning scripts (L12, H12) · M, test hosts only

- **L12:**
  - Delete by handle: open each directory with `FILE_FLAG_OPEN_REPARSE_POINT`, check the reparse
    attribute on the handle, then enumerate and delete relative to it.
  - Or, the simpler option: first take back ownership and ACLs without following links
    (`icacls /L`), so the test account can no longer swap entries, then delete.
  - Correct the header's "never follows a link" claim.
- **H12:**
  - Before touching `${KEY_DIR}`, assert it is root-owned with no group or other write.
  - Use `chgrp -h`, and refuse symlinks.
  - In `--remove`, run the checksum preflight and the ownership check before deleting
    `${tests_dir}`.
- **Verify on:** a Windows host with a separate `-TestAccount` (L12), and a Linux test host (H12).
- After W1's H11, these scripts no longer ship to consumers, so the exposure is test hosts only.

## 4. Order

The tables below give the order in which the workstreams' items land.

**Phase 0 — now, no code (maintainer):**

| Item | Size |
|---|---|
| W1 settings and token checks | S |

This settles M2's severity. If either the tag ruleset or the required reviewers is missing, M2 is
high until fixed.

**Phase 1 — the mediums and low-to-mediums, before 0.9.4:**

| Item | Size | Verify on |
|---|---|---|
| W2 (M1, L6) | M | here |
| W3's LM1, in both places | S | here |
| W4's LM2 | M | here, against a dev Vault |
| W1 code (D2, H9, H11) | M | a fork or staged pre-release |

**Phase 2 — the lows, before 0.9.4 where possible:**

| Item | Size | Verify on |
|---|---|---|
| W4's L1–L4 | M | here |
| W5's L5, L8 | S | here |
| W3's L7 | S | here |
| W7's L11 | S | Linux |
| W6's L13, L14 | S | Linux and macOS |
| W6's L9, L10 | L | Windows |
| W8's L12 | M | Windows |

**Phase 3 — hardening, in 0.9.4 or the next release, in this order:**

| Group | Items |
|---|---|
| W3 | H1, H2, H8, the D7 store pins, then H3's doc and the H14 certificate items |
| W4 | H4, H6, H5, H7, then the H14 Vault items |
| W5 | H13 |
| W7 | H10, the H14 binding and flags items |
| W6 | the H14 Windows and macOS items |
| W8 | H12 |

The order follows the review's "by value" order where it gives one, and puts denial-of-service and
fail-open items ahead of tidy-ups.

The deferred decision (D6, the revocation switch) is recorded in the review document, not built.

## 5. How each fix is done

- One commit per workstream phase. Every fix has a test that fails without it, as in the port.
- Tick the box in the review document, with the commit, when an item is fixed or decided.
- Each user-visible change gets a 0.9.4 release-note entry under Fixes (or Breaking, for D1).
- A fix whose verification host isn't available is committed with "not yet run on Windows" (or
  similar) in its review-document entry, as the port plan did.
- Dropped (2026-12-23): recording findings that apply to the other ports in
  `hkdfguard-dotnet/docs/security-review-findings.md`, which was removed on purpose (`2d1176d` in
  hkdfguard-dotnet).
