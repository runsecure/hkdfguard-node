# Plan: remediate the second security review (2026-12-22)

**Date:** 2026-12-22 · **Branch:** `feature/AddNativeEncryptDecrypt` (HEAD `03c11dc`)
**Findings:** [security-review-2026-12-22.md, "Second review"](security-review-2026-12-22.md#second-review-commit-53b7aa7).
Item IDs (M3, LM3–LM6, L15–L27, H15) refer to it. The review was written at `53b7aa7`. The only
source change since is `28109ce` (duplicate JSON keys, and S-1-18-1 and S-1-5-10 added to
`NEVER_TRUSTED`), which touches none of the locations below except `windows.ts`. Every location was
re-read against HEAD for this plan and still matches.

Follows on from [security-remediation-2026-12-22.md](security-remediation-2026-12-22.md). Its
decisions D1–D8 still stand; this plan numbers on from D9 and W9.

## Status (2026-12-22)

Phase 4's W9 (M3, LM5, L25, L26) is done. Its workflow steps were tested in a `node:22` container
with a mock `npm` (39 cases, including the old steps letting each case through) and against the
real registry with npm 10.9.9 and 11.20.0. It has not run on GitHub: try it with a pre-release
before 0.9.4. Committed as `75c0eb9`.

Phase 4's LM3 and LM4 are done (2026-12-23). LM3 is as D9, plus a check before each request
(changing a caller's agent afterwards fails the request), and its `secureProtocol` rule is an
allow-list of `TLSv1_2_method` and `TLSv1_2_client_method`: Node refuses `minVersion` beside any
`secureProtocol`, so `TLS_method` can't be narrowed. Committed as `0a69ed5`.

Phase 5 is done here (2026-12-23), with each fix's test failing on the old code, except where noted:
- W10 (L15, L16, L17), W11 (L18, L19, L20) and W13 (L24, L22): done as planned. L22 was also run
  as root in a Debian container with `fs.protected_symlinks=1`.
- W12's LM6 and L21: done, tested with a fake add-on only, so **not yet run on Windows**. L21 adds
  `verifyTrustedLocationSync` rather than an attribute call per caller. The caches and `tls.ts` call
  it before any `fs` call. L21's tests import the new function, so they couldn't be run on the old code.
- W12's L23: done as D12, tested with mountinfo fixtures and against a real `/proc/self/mountinfo`
  in a container, but **not against a real user FUSE mount**. The `lstat` hang stays possible,
  because the walk runs before the filesystem check; the README says to keep trusted files off FUSE
  you don't control.
- W14's L27: an existing test folder is deleted by handle and made again, then checked to hold
  exactly the three grants and be owned by Administrators; an untrusted owner is refused. This
  replaces the planned `Set-Acl` and `icacls /reset /T`, which act through a path and could follow a
  link the test account planted. It parses in PowerShell 7 but is **not yet run on Windows**.

The Windows and FUSE checks are left for the platform sessions.

Phase 6 (H15) is done (2026-12-23), in the planned order, each code fix with a test that fails on
the old code:
- `withSpan` runs the operation once.
- The ACE over-read is closed, and a SID that doesn't fit its ACE is refused too.
- AWS refuses not-found after a capture, and the Azure writer requires `SecretNotFound`.
- Vault headers are built on `Object.create(null)`, in `vaultHeaders` as well.
- The two SIDs are added.
- The PKCS#12 comment is corrected.
- D15 is recorded in `macpolicy.ts`.

The native change compiles with mingw-w64 and gcc but is **not yet run on Windows**. H15's "to
check on the platforms" items stay open for the Windows and macOS sessions. Phase 5 was
committed as `a548e52` and phase 6 as `099b99e`.

D15's open question is answered: on stock macOS 27.3, `/Library`, `/Library/Application Support`
and `/Users` are `drwxr-xr-x`, with no ACL entries, so none is group-writable.

Both macOS items in H15's "to check on the platforms" list were checked here with scratch
keychains, and the search list was restored afterwards:
- An identity's key is confined to the searched keychain.
- A search of a locked keychain needs no interaction.
`copy_items` now turns interaction off as well. What's left needs other hosts: H15's three Windows
checks, the Windows runs of LM6, L21, L27 and the ACE fix, and L23 against a real user FUSE mount.

## 1. Summary

The second review found one medium, four low-to-medium, thirteen lows and one hardening group, all
open. Six first-review fixes have gaps, and each gap is now a finding of its own:

| Gap in | Tracked as |
|---|---|
| LM1 (certificate parser differential) | LM4 |
| L5 (ephemeral key retention) | L24 |
| L9 (Windows oplock stall) | LM6 |
| L10 (Windows reparse points) | L21 |
| H2 (DER amplification) | L19 |
| H9 (release job split) | LM5 |

The fixes fall into six workstreams. Three findings are about the release workflow (M3, LM5, L25),
so **W9 has to land before 0.9.4 is released.** Nothing else blocks the release, but LM3 and LM4
should land with it, because each contradicts a claim the docs make today.

Fixes that need a host this machine can't provide:
- Windows: LM6, L21, L27 and the native over-read in H15.
- A Linux host with FUSE and `user_allow_other`: L23.
- GitHub itself, through a staged pre-release: M3, LM5 and L25.

## 2. Decisions

Each row gives a recommendation. These choices change behaviour, or diverge from the other ports.

| # | Question | Recommendation |
|---|---|---|
| D9 | LM3: a caller's agent that doesn't set `rejectUnauthorized` | **Refuse it.** Require `agent.options.rejectUnauthorized === true`, and tell the caller in the error to set it. Setting it on the request doesn't work: the agent's own `false` would still win. |
| D10 | L15: which GETs count as writes | **A deny-list plus documentation.** Treat a GET as a write when its path has a `creds` or `sts` segment anywhere, so mounts with custom names are covered, or ends in `cubbyhole/response`. Document that other dynamic-secret reads are replayed, and point callers to `RetryPolicy`. Mount names are arbitrary, so the list can't be complete. Offer the same rule to the other ports. |
| D11 | L20: `Thumbprint` on a trust-only bundle | **Trust only the pinned certificate,** which is what the README already promises ("takes only that one"). If the .NET port trusts the whole bundle, record it there as a finding. |
| D12 | L23: FUSE | **Refuse FUSE mounted by an ordinary user.** Read the mount's `user_id=` from `/proc/self/mountinfo`, and refuse when it isn't 0. Root-mounted FUSE stays allowed, as L14 decided. The main-thread `lstat` hang becomes moot for user mounts. For root mounts, document it. |
| D13 | L26: `npx -p node@22 -p npm@10` in `check.sh` advice | **Pin exact versions** in `check.sh` and the README, and add a line recommending nvm/`setup-node` for anyone who doesn't want `npx` installs. |
| D14 | LM6: how to bound the thread-pool cost | **Both:** run at most one open at a time per path (a per-path queue, with the quarantine checked again after waiting), **and** cap concurrent async opens across all paths at 2. The per-path queue alone still lets many oplocked files take every thread. |
| D15 | H15, macOS `/Library` group-writable | **Document only.** It needs an `admin` member, whom the model already trusts with `/Library`. Revisit if a stock macOS turns out to make it group-writable. |

## 3. Workstreams

Sizes: S is under half a day, M is about a day, L is more.

### W9. Release workflow (M3, LM5, L25, L26) · M, verify on GitHub

- **M3: a mixed-commit release.**
  - In "Publish to npm", when `npm view "$name@$VERSION"` finds the version, compare its
    `dist.integrity` with the local tarball's `sha512-<base64>`. Compute that with
    `node -e`/`openssl dgst -sha512 -binary | base64`. On a mismatch, fail and name the package. On a
    match, skip it as today.
  - Test for presence by output, not exit status: absent means `E404` in `--json` error output, or
    empty stdout. Treat any other error as fatal, as in L25. Confirm the behaviour on the pinned
    npm 11.20 during the pre-release.
  - Change the note at `:348` ("a run that failed part-way can be re-run") to say that re-running is
    safe only through "Re-run failed jobs". A fresh dispatch of a part-published version now fails
    if `main` has moved.
- **LM5: tie the artifact handoff together.**
  - In `pack`, compute one digest: `sha256sum` over the sorted `*.tgz` hashes plus
    `publish-order.txt`. Expose it as `outputs.digest`.
  - In `attest`, `publish-npm` and `github-release`, recompute that digest from the downloaded
    artifact before doing anything else, and fail if it differs from `needs.pack.outputs.digest`.
    The per-file `.sha256` files can stay, for consumers of the release.
  - Correct the header comment at `:185`. `build` runs lockfile code too. The protection is that no
    job holding `id-token` runs any of it.
  - Record what is left: a compromised dependency inside `pack` itself can still change the
    tarballs before they are hashed. Only reproducible builds would close that, and they're out of
    scope.
- **L25: the `latest` guard.**
  - Use `npm view "$name" dist-tags.latest --json`. Treat `E404` as a new package. Fail on any other
    error.
  - Check every package in `publish-order.txt`, not just the first.
- **L26 (D13):** pin `node@22.x.y` and `npm@10.x.y` in `scripts/check.sh` (lines 14, 41, 48 and 89)
  and in the README (line 771).
- **Tests:**
  - A run on a fork: publish to a scratch scope, or let a `--dry-run` path take over `npm publish`.
    In that run:
    - Change a tarball between `pack` and `publish-npm`; the run must fail.
    - Dispatch the same version twice with a commit in between; the second run must fail on the
      integrity mismatch.
  - A unit-style run of the `latest` guard script, with mocked `npm view` output for: E404, ETIMEDOUT
    (must fail), lower, equal and higher.
- **Verify:** on the `v0.9.4-rc.N` pre-release. Also confirm that the GitHub Actions app is on the
  `v*` ruleset's bypass list (the trigger for M3).

### W10. Vault client (LM3, L15, L16, L17, Vault header item of H15) · M

- **LM3 (D9):**
  - `checkTlsOptions`: refuse an agent unless `options.rejectUnauthorized === true`.
  - `checkAgentTlsVersion`: replace the deny pattern with an allow-list. Accept a `secureProtocol`
    only if it is `TLSv1_2_*` or `TLSv1_3_*`. Accept `TLS_method`/`TLS_client_method` only together
    with a `minVersion` of `TLSv1.2` or above. Refuse the rest, including `TLSv1_client_method`.
  - Read the agent's options once, at construction, and keep the values checked. Document that
    changing `agent.options` afterwards is unsupported; a caller's agent can't be frozen.
  - Update `VaultConnectionOptions.agent`'s doc and `docs/how-to/use-hashicorp-vault-client.md`
    (lines 57-58) with the new requirement.
- **L15 (D10):**
  - In `retry.ts`, add `isDynamicRead(path)`. Strip `/v1/` and any namespace, then match a `creds`
    or `sts` segment, or a `cubbyhole/response` ending.
  - `defaultRetryPolicy` treats a match as a write.
  - Fix the "changes nothing" comment, and document the rule beside the existing unwrap rule.
- **L16:**
  - `v1Path`: refuse any character outside `\x21-\x7e`. Report it by position, not value, as the
    H14 fix does.
  - `#send`: retry a thrown failure only if it is a network failure. That means a `code` from an
    allow-list (`ECONNRESET`, `ECONNREFUSED`, `ETIMEDOUT`, `EPIPE`, `ENOTFOUND`, `EAI_AGAIN`,
    `EHOSTUNREACH`, `ENETUNREACH`, `ERR_SOCKET_*`, `UND_ERR_*`), or the client's own attempt
    timeout. Anything else, including `ERR_UNESCAPED_CHARACTERS`, a `TypeError`, or the
    `ERR_HKDFGUARD_INVALID_VAULT_TOKEN` from `putProtectedToken`, is thrown at once.
  - The retry log line escapes control characters in the path (defence in depth).
- **L17:** `escapeSingleSegment` refuses `''`.
- **H15, request headers:** build them on `Object.create(null)` in `client.ts:801` (and anywhere
  else that builds headers from `HEADER_NAME`-checked input).
- **Tests:**
  - An agent without `rejectUnauthorized`, one with `false`, and one with `true`: refused, refused,
    accepted. Run the accepting case under `NODE_TLS_REJECT_UNAUTHORIZED=0` against a self-signed
    test server; it must fail verification.
  - `secureProtocol` set to `TLSv1_client_method`, and `TLS_method` without `minVersion`: both
    refused.
  - A GET of `database/creds/r` answered 502 is not retried. The same for `ns1/db2/creds/r` and
    `cubbyhole/response`. `secret/data/x` is still retried.
  - `read('secret/x\nFORGED')`: rejected with `InvalidArgumentError` before any request, with no
    retry and no log line.
  - A thrown non-network error inside `#sendOnce` is not retried.
  - `transitRotateKey('')` is refused. Add it to `generated-api.test.ts:42-45`.
  - A header named `__proto__` or `constructor` is sent as given, and doesn't touch the prototype.
- **Verify:** here, plus one run against a dev Vault for the retry rule.

### W11. Certificates and DER (LM4, L18, L19, L20, PKCS#12 comment of H15) · M

- **LM4:**
  - `parseCertificates`: a file whose first byte is `0x30` is DER, and only DER. A PEM file never
    starts with `0x30` (`'0'`), not even after a BOM. Otherwise search for `-----BEGIN` as today.
  - Then the DER branch's `parseCertificate` round-trip refuses any file that also holds PEM text
    which node:crypto would read instead.
- **L18:** `ProviderKeySource.decrypt` refuses `pkcs1` up front, with the same error as
  `StoreKeySource`. Keep `decryptionRefused` as a second line of defence.
- **L19:**
  - `octets`/`collect`: pass a shared budget, with at most `MAX_CHILDREN` segments in total across
    all nesting levels. Sum the lengths in a first walk, then copy straight into one buffer, so no
    per-segment `Buffer` is kept.
  - `readAt`: count the children in the indefinite-length loop, and throw past `MAX_CHILDREN`.
- **L20 (D11):** with `Thumbprint` set and no private key, `createSecureContext`'s `ca` is only the
  pinned certificate. Say so in the README (lines 71-75).
- **H15, PKCS#12 comment:** use H1's measured numbers in `pkcs12.ts:36-41`: about 8–14 s at the cap,
  and about 7 s for a no-password trust-only file. Lowering the cap is a separate decision, and isn't
  proposed here.
- **Tests:**
  - Run LM1's input (DER for A, with B's PEM in an extension) through `parseCertificates`: refused,
    or read as A, never as B. Add it to `dn.test.ts` or a new `files.test.ts`.
  - With a provider key source, `decrypt(…, { padding: RSA_PKCS1_PADDING })` is refused without
    calling `privateDecrypt` (use a spy).
  - Both L19 shapes, generated in the test: the nested 1 MiB shape and the indefinite `30 80` shape.
    Each is refused fast; assert under 200 ms and a bounded heap delta.
  - A two-certificate PEM bundle with `Thumbprint` pinning the first: the second isn't trusted. A
    TLS handshake signed by the second must fail.
- **Verify:** here.

### W12. Trusted files (LM6, L21, L23, securefile and native items of H15) · L, Windows-heavy

- **LM6 (D14):**
  - In `withWindowsFileAsync`, keep a `Map<lowercased full path, Promise>` of opens in flight. A
    second caller waits for the first to settle, then calls `refuseWhileTimedOut` again before
    queuing its own open. A path that timed out is then refused for everyone queued behind it.
  - Add a small semaphore of 2 around `addon.openFileAsync`, so at most two thread-pool threads are
    ever held by opens.
  - Correct the README (line 511), which mentions only a 5-second hold: say how many threads opens
    can take, and how long.
- **L21:**
  1. `fullPath`: run `verifyPathForm` on `addon.fullPath(path)`, which is lexical
     (`GetFullPathNameW` does no I/O), **before** `expandShortNames`, then again on the expanded
     path.
  2. `verifyFolders` with `skipMissing`: when a folder is missing, throw `ENOENT` straight away,
     without opening. Its parent has just been verified, which makes "not found" a trusted answer.
     There is then no open for a junction created at the missing name to redirect. Update the race
     note in `windows.ts:16-17`.
  3. Callers that `stat` by path:
     - Add `statTrustedFile(path, trust)` to securefile, returning `{ size, modifiedMs } | missing`.
     - On Windows it runs the same pre-open checks and then reads the file's attributes with
       `FILE_FLAG_OPEN_REPARSE_POINT`. Elsewhere it uses the existing walk and `lstat`.
     - Use it in `cache-jsonsecretsfile/src/cache.ts:130`, `:320` and
       `cache/src/filepersecret.ts:115`.
     - In `integration-hashicorpvault/src/tls.ts:259, 268`: verify the CA directory through
       securefile first, then `readdirSync(dir, { withFileTypes: true })`, which doesn't follow
       entries. Skip anything that isn't a plain file, and let `readTrustedFileSync` judge the rest.
       Remove the per-entry `statSync`.
- **L23 (D12):**
  - Add a mountinfo lookup to `unix.ts`: find the mount holding the file (longest matching mount
    point; `st_dev` must match), and read its fstype and super options.
  - When the type is `fuse*` and `user_id=` isn't 0, refuse with `EPERM` and a message naming FUSE.
  - Apply it at the file and at every folder whose `statfs` type is FUSE (`0x65735546`).
- **H15, `NEVER_TRUSTED`:** add S-1-18-2 and S-1-3-1.
- **H15, native over-read:** in `hkdfguard_native.c:1355-1360`, check
  `header->AceSize >= sizeof(ACE_HEADER) + sizeof(ACCESS_MASK)` before reading `Mask`.
- **H15, macOS `/Library` (D15):** extend the header note in `macpolicy.ts`. No code change.
- **Tests:**
  - With a fake add-on whose `openFileAsync` hangs, 100 concurrent lookups of one path queue exactly
    one open. Once it times out with `EBUSY`, the other 99 are refused without an open. 10 different
    paths never have more than 2 opens in flight.
  - Fake add-on, L21:
    - A path holding `~` under a UNC root is refused before `longPath` is called.
    - A missing first-level folder answers `ENOENT` without `openFile`.
    - The caches and `tls.ts` no longer call `fs.stat` (spy on `fs`).
  - L23: parse fixtures of mountinfo lines (a root FUSE mount, a user FUSE mount with `user_id=1000`,
    and an ordinary ext4 mount), each through the decision function.
  - `NEVER_TRUSTED` gets the two new SIDs in `windows.test.ts`.
- **Verify:**
  - Windows, for the oplock behaviour (take one with a small helper and never acknowledge the
    break), the `~` ordering, and the missing-folder answer.
  - A Linux VM with `user_allow_other`, for a real `fusermount` (`sshfs` or a `fusepy` passthrough).
  - The native check compiles with mingw (`-Wall -Wextra -Werror`), as before.

### W13. Key ring, pipeline, telemetry and the cloud caches (L22, L24, the remaining H15 items) · M

- **L24:**
  - `KeyRing.add` already finds the key it supersedes (`previous`). When the ring has a rotation
    and `previous` is ephemeral, call a new `Rotation.superseded(previous, now)`. It stamps
    `supersededAt` and calls `#scheduleRetirement`.
  - This must work with `disableEphemeralKeyRotation`, which is exactly the case L24 found.
- **L22:**
  - Replace `mkdir -p` and the lexical `stat` walk with one walk from `/` down, component by
    component:
    - `lstat` each component.
    - A symbolic link must be owned by root or this account, or it is refused. A permitted link is
      followed by resolving it, and the walk continues from its target's real path, checking those
      folders too.
    - A missing component is created with `mkdir` (no `recursive`) after its parent has passed, and
      then checked like any other.
  - Correct the public docstring at `:204-205` and the comment at `:536-543`.
- **H15, `withSpan`:**
  - Add a `started` flag, set as `traced` begins.
  - When the tracer returns without having called `traced`, mark the span as abandoned before
    running the fallback, and make any later `traced` a no-op that ends its span.
  - The operation then runs exactly once.
- **H15, Azure pipeline 404:** in `pipeline-azurekeyvault/src/writer.ts:122`, treat a 404 as
  missing only when `error.code === 'SecretNotFound'`, as the cache does.
- **H15, AWS cache:** in `cache-awssecretsmanager/src/cache.ts:106-113`, return "missing" only when
  nothing was captured. When something was captured, apply the name check.
- **Tests:**
  - `add(higher)` over an ephemeral current key, with rotation disabled. Advance fake timers past
    the retention; the old version is removed and closed.
  - L22, on Linux and macOS, as unit tests in a temp dir:
    - A link above the output folder, owned by another uid (root runs the test in CI, or skip it
      when unprivileged), is refused.
    - A link owned by this account is followed, and its target's parents are checked.
    - A path with no links is created as before.
  - A fake tracer that calls its callback on a later tick: the operation runs once, and the late
    callback is a no-op.
  - Azure: a 404 with no `SecretNotFound` code surfaces as a transport error.
  - AWS: a captured body followed by `ResourceNotFoundException` on retry goes through the name
    check.
- **Verify:** here (Linux in a container for L22's `protected_symlinks` interplay, and macOS).

### W14. Provisioning scripts (L27) · S, Windows test hosts only

- **L27:**
  - If `$testFolder` exists, refuse unless its owner is SYSTEM, Administrators or the test account.
  - Then replace the DACL with a protected `Set-Acl` holding exactly the three grants, rather than
    merging with `icacls /grant:r`.
  - Reset what is below it with `icacls $testFolder /reset /T` after the parent ACL is set, or
    delete and recreate the test key files.
  - Make the comment at 654-655 and the header at 13-16 match what the script now does.
- **Tests:** run on a Windows test host:
  - Pre-create the folder with an extra `Everyone:(OI)(CI)F` ACE. After the script, the ACE is gone.
  - Pre-create it owned by a non-trusted account. The script refuses.
- **Verify:** Windows. The C# and PowerShell parse checks run here, as with L12.

## 4. Order

**Phase 4: before 0.9.4 is released.**

| Item | Size | Verify on |
|---|---|---|
| W9 (M3, LM5, L25, L26) | M | fork, then `v0.9.4-rc.N` |
| W10's LM3 | S | here |
| W11's LM4 | S | here |

M3 and LM5 decide whether 0.9.4 can be trusted as published. LM3 and LM4 each contradict a claim
the docs already make.

**Phase 5: the remaining low-to-medium and lows, in 0.9.4 where possible.**

| Item | Size | Verify on |
|---|---|---|
| W10's L15, L16, L17 | M | here, dev Vault |
| W11's L18, L19, L20 | M | here |
| W13's L24, L22 | M | here, Linux, macOS |
| W12's LM6, L21 | L | Windows |
| W12's L23 | M | Linux VM with FUSE |
| W14's L27 | S | Windows |

**Phase 6: H15, in this order.**

1. `withSpan` runs the operation once (it touches decrypted output).
2. The native ACE over-read.
3. The AWS capture check, then the Azure 404.
4. Vault headers on `Object.create(null)`.
5. The `NEVER_TRUSTED` SIDs.
6. The PKCS#12 comment.
7. The macOS `/Library` note (D15).

**Platform checks:** H15's "to check on the platforms" items go to the Windows and macOS sessions
that verify W12. Each is recorded in the review document as confirmed or turned into a finding.
None is a code change yet.

## 5. How each fix is done

As in the first plan:
- One commit per workstream phase.
- Every fix has a test that fails without it.
- Tick the box in the review document with the commit.
- Each user-visible change gets a 0.9.4 release-note entry.
- Nothing has been meaningfully released, so no fix keeps old behaviour for compatibility: change
  defaults, signatures or accepted inputs outright, with no deprecation path or opt-out.
- A fix that couldn't be run on its platform says so ("not yet run on Windows") in its review
  entry.
- Also tick the six first-review "Second review" cross-reference boxes (LM1, L5, L9, L10, H2, H9)
  when the matching new finding is fixed.
- Dropped (2026-12-23): recording findings that may apply to the other ports in
  `hkdfguard-dotnet/docs/security-review-findings.md`. That document was removed on purpose
  (`2d1176d` in hkdfguard-dotnet), and nothing replaces it.

Still open from the first review, and not part of this plan: the outside-the-repo checks (the
`release` environment's branch rule and admin bypass, the `NPM_TOKEN` secret and its token,
"disallow tokens" on each package, the scope's 2FA, and `npm audit`). They remain the maintainer's
before 0.9.4.
