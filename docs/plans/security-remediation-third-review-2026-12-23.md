# Plan: remediate the third security review (2026-12-23)

**Date:** 2026-12-23 · **Branch:** `feature/AddNativeEncryptDecrypt` (HEAD `40ba0fa`)

This document holds both the third review's findings and the plan to fix them. The earlier review
and remediation documents were removed in `51b932e`; read them with
`git show 51b932e^:docs/plans/security-review-2026-12-22.md` and
`git show 51b932e^:docs/plans/security-remediation-second-review-2026-12-22.md`. IDs continue from
them: findings LM7, L28–L42 and H16 here; decisions from D16; workstreams from W15. Earlier
decisions D1–D15 still stand.

Tick a box once the fix is committed, and note the commit beside it.

## 1. Summary

**What was reviewed:** HEAD `40ba0fa`, which includes the second review's fixes (`75c0eb9`,
`0a69ed5`, `a548e52`, `099b99e`, `bc902d4`) and `28109ce` (duplicate JSON members).

**How:** earlier passes were sliced by package. This one was sliced by technique across all
packages: parsers and canonicalisation; concurrency and secret lifetime; documented claims versus
code and the public API; native code and the platform trust boundary. Every fix made since the
second review was also read line by line.

**Result:** no critical, high or medium finding. One low-to-medium (LM7), fifteen lows (L28–L42),
three residuals in second-review fixes (R1–R3) and a hardening group (H16). Every second-review fix
read is correct apart from those residuals.

**How sure we are:** nothing was run on this machine for this review. Every finding is *code-traced*
unless marked *unconfirmed*, which means it depends on platform behaviour (Windows, macOS, FUSE,
`rpm`, Vault, .NET) that couldn't be checked here. Line numbers refer to `40ba0fa`; search by the
quoted code if they have moved.

**Hosts needed:**
- Linux with FUSE and `user_allow_other`: LM7 (and its network-filesystem variant).
- macOS: L28. No macFUSE needed: a disk image shows it on stock macOS (see §7).
- Windows: L29, L30, L31, and the short-name test for R-items touching `trustedfile.ts`.
- An RPM-based Linux (Fedora, RHEL): L32. A Fedora container is enough.
- Everything else can be fixed and tested on any machine.

**Release:** nothing here blocks 0.9.4 on its own, but L40 (the README's release-gate claim) and L39
(DEK delivery samples) are documentation people copy or rely on; fix them before the release notes
go out.

## 2. Findings

### Low to medium

#### LM7. The local-filesystem check skips folders traversed before a symbolic link

- [x] Fixed (2026-12-23, phase 8, `8b0b2fb`): D16. `resolveTrusted` reports every path it accepts, and `verifyLocalFilesystem` and `verifyLocalMount` check those as well as the resolved file's folders. Tested with fakes on Linux and macOS. **Confirmed against a real daemon** in a Docker container with `user_allow_other`. A non-root `bindfs` mount over the user's own folder on the path showed that folder and a link in it as root's, with the link pointing to a root-owned file. The old code read the file through it; the new code refuses with `EPERM` at the mount.

**Where:** `packages/securefile/src/trustedfile.ts:552-554` (`withUnixFile`);
`packages/securefile/src/unix.ts:120-175` (`resolveTrusted`), `:389-407` (`verifyLocalFilesystem`),
`:419-435` (`verifyLocalMount`).

```ts
const resolved = resolveTrusted(absolute, trust, statusOrUndefined, readLink, (p) => aclWriters(p, addon));
verifyLocal(path, resolved, addon);
```

**Mechanism.** `resolveTrusted` follows a symbolic link owned by root or a trusted user, and an
absolute target restarts the walk from `/`. `verifyLocalFilesystem` (Linux) and `verifyLocalMount`
(macOS) then walk only the *resolved* path and its parents. A folder passed through before the link
is never checked for its filesystem.

**Who:** L23's attacker: a local account (or code running as the service's own uid) that owns a
folder D on the configured path, on a host with `user_allow_other`.

**Trigger:**
1. They mount FUSE on D. The daemon reports D as uid 0, mode 0755, with no ACL.
2. It reports `D/secrets.json` as a uid-0 symbolic link to a genuinely trusted file T elsewhere.
3. `resolveTrusted` accepts D, follows the "root-owned" link and returns T.
4. The filesystem check walks T's folders only, so nothing on the FUSE mount is ever passed to
   `statfs`.

**Impact:** the attacker chooses which trusted file the service reads: a stale backup of the key or
secrets file (rollback), or a different CA bundle or certificate. They can't supply their own bytes.
Without FUSE the same path is refused at D. The same shape applies to a link on a deny-listed
network filesystem that points to a local file.

**Status:** logic code-traced; FUSE daemon behaviour *unconfirmed*.

**Fix (D16):** have `resolveTrusted` return (or report through a callback) every directory it
accepted, and run the filesystem check on each of them as well as on the resolved file's folders.
Keep the existing walk.

**Tests:** with fakes for `getStatus`, `readLink` and `typeOf`/`mountOf`: a path whose second folder
is FUSE (user-mounted) and holds a root-owned link to a local file must be refused; the same with
NFS; a root-mounted FUSE folder still passes. On a FUSE host, repeat with a real user mount.

### Low

#### L28. macOS: a user-mounted FUSE volume still passes

- [x] Fixed (2026-12-23, phase 8, `8b0b2fb`): D17 as amended. The add-on's `filesystem()` returns `owner` (`f_owner`), and `verifyLocalMount` refuses any volume whose owner isn't 0 with `EPERM`, whatever its type. Tested with fakes, and with an opt-in real test (`HKDFGUARD_TEST_MACOS_MOUNT=1`). That test attaches an APFS image with `-owners on` and checks that a file on it, and a link on it to a trusted file elsewhere, are both refused. The old code read the file. macFUSE itself wasn't tried.

**Where:** `packages/securefile/src/unix.ts:419-435` (`verifyLocalMount`);
`packages/securefile/native/hkdfguard_securefile.c:1023-1042` (`filesystem()`).

**Mechanism.** L23's fix (D12) reads `/proc/self/mountinfo`, so it is Linux-only. On macOS the
add-on reports only `MNT_LOCAL`, `f_fstypename` and `MNT_IGNORE_OWNERSHIP`, and `verifyLocalMount`
refuses only non-local and ownership-ignored volumes.

**Trigger:** on a Mac with macFUSE (or an FSKit user filesystem), an account that owns a folder on
the configured path mounts over it with `-o local` and a daemon reporting uid 0, 0644, no ACL. The
daemon's bytes are returned as trusted.

**Status:** *unconfirmed* (macFUSE's `local` option and `allow_other` rules). **Confirmed without
macFUSE (2026-12-23, macOS 27.3):** an ordinary user attached an APFS disk image over a folder they
own with `hdiutil attach -owners on`. `statfs` reported `MNT_LOCAL`, no `MNT_IGNORE_OWNERSHIP`,
`f_owner` 501 and type `apfs`, so today's check passes it. An image built elsewhere can hold
root-owned 0644 files, so the attacker supplies the bytes. That is worse than LM7, and should be
rated low-to-medium. Without `-owners on`, the same attach sets `MNT_IGNORE_OWNERSHIP` and is
already refused.

**Fix (D17, amended in §7):** have `filesystem()` also return `statfs.f_owner`, and refuse every
volume whose owner isn't 0, whatever its type. The `apfs`/`hfs` exception first proposed here is the
case shown above. Every system volume on the test Mac (`/`, `/System/Volumes/*`, the Preboot,
Recovery and cryptex mounts) has `f_owner` 0.

**Tests:** unit tests with a fake `filesystemOf` reporting `f_owner` 501 and 0; on a Mac with
macFUSE, a real user mount.

#### L29. Windows: short-name expansion still walks through a link before the folder check

- [x] Fixed (2026-12-24, phase 11): `fullPath` takes the trusted principals: when the path holds `~`, it runs `verifyFolders` (with `skipMissing`, and the path itself for a folder) on the path as given before `expandShortNames`, then the callers walk the expanded path as before. The comment now says so. Tests with the fake add-on: `C:\KEYS~1\app\secret.txt` with `C:\KEYS~1` a reparse point is refused with `longPath` never called (sync, async and `verifyWindowsLocation`; fails on the old code), and a clean short path is walked as given, then expanded, then walked again. Run on macOS with the fake; **not yet run on Windows** against a real junction.

**Where:** `packages/securefile/src/trustedfile.ts:451-458` (`fullPath`), called from
`beforeWindowsOpen` (`:316-323`) before `verifyFolders`.

```ts
verifyForm(addon, full);
if (!full.includes('~')) return full;
const expanded = expandShortNames(full, addon.longPath);
```

**Mechanism.** L21's fix checks the path's *form* (UNC, device) before expanding, but a directory
symbolic link or junction inside an otherwise local path isn't visible to `verifyForm`.
`GetLongPathNameW` (`hkdfguard_securefile.c:169`) reads every component, following such a link.

**Trigger:** the configured path contains `~`, and an account that can create entries in one of its
folders has made a link there to `\\attacker\share`. It is contacted before the top-down walk would
refuse it.

**Impact:** outbound SMB authentication as the service account. No content is trusted. Only paths
containing `~` are affected.

**Status:** ordering code-traced; *unconfirmed* on Windows. The comment at `:443-450` claims this
case is covered.

**Fix:** run `verifyFolders` (with `skipMissing`) on the *unexpanded* path first; expand only once
every folder has passed, then run the walk again on the expanded path. Or expand one component at
a time, each under a parent already verified. Correct the comment.

**Tests:** with the fake add-on: a path `C:\a~1\b\key` where `C:\a~1` is a reparse point must be
refused without `longPath` being called.

#### L30. Windows: the open cap and quarantine are per module instance, not per process

- [x] Fixed (2026-12-24, phase 11): D18 as amended. `openFileAsync` no longer uses `napi_async_work`: requests go into a process-wide queue served by two threads the add-on makes on first use (`OPEN_THREADS`), with the per-path rule (a path being opened waits) and a 30 s quarantine table (`OPEN_BACKOFF_MS`, 256 paths, case-insensitive) beside it, all under one critical section, and each result returns to the asking thread through a `napi_threadsafe_function` (closed, not leaked, when a Worker's environment is gone). The JavaScript cap and quarantine stay as each module's first line; their comments and the README say what is process-wide now. Compiles with mingw-w64 and gcc (`-Wall -Wextra -Werror`) and node-gyp on macOS. **Not yet run on Windows.** Windows-only tests: 24 concurrent reads from the main thread and two Workers each reach the thread that asked; Workers terminated with opens in flight leave later reads working. An open can't be held up on demand without another process's oplock, so the cap and quarantine themselves have no test.

**Where:** `packages/securefile/src/trustedfile.ts:289-293` (`MAX_ASYNC_OPENS`, `asyncOpens`,
`opensInFlight`), `:415-416` (`timedOut`).

**Mechanism.** LM6's fix (D14) caps async opens at two and remembers timed-out paths in
module-level state. A Worker thread loads its own copy of the module, and so does a second
installed copy of the package; libuv's thread pool is shared by the whole process.

**Trigger:** the LM6 attacker oplocks two files. The main thread and one Worker each read both, and
four opens hold all four default pool threads for 5 s, repeatably, since neither instance sees the
other's quarantine.

**Impact:** `fs`, `dns.lookup`, crypto and zlib stall process-wide. Availability only. Defeats D14's
"at least two pool threads stay free".

**Status:** code-traced; *unconfirmed* on Windows.

**Fix (D18):** keep the state process-wide. Sharing it through `globalThis` doesn't help, since
each Worker has its own globals, so either: (a) move the cap and quarantine into the add-on (C, one static table per process, guarded by a
critical section); or (b) document that each Worker and each copy of the package gets its own cap,
and size `UV_THREADPOOL_SIZE` to suit. Recommended: (a), since the add-on already has the timed
open.

**Tests:** a C-level test (or a fake add-on test that loads the module twice) showing the third
concurrent open waits.

#### L31. securefile's copy of the ACE reader was not given H15's bounds check

- [x] Fixed (2026-12-23, phase 8, `8b0b2fb`); not yet run on Windows: the three-part check from `hkdfguard_native.c`, and a short ACE refuses the descriptor. `ace->Mask` and the SID are no longer guarded by `AceSize >= 8` and `> 8`. Compiles with mingw-w64 and gcc (`-Wall -Wextra -Werror`). No C unit test: a hand-built ACL needs Windows to run.

**Where:** `packages/securefile/native/hkdfguard_securefile.c:236-250` and `sid_value` (`:198-204`).

```c
CHECK(napi_set_named_property(env, entry, "mask", js_uint(env, header->AceSize >= 8 ? ace->Mask : 0)));
CHECK(napi_set_named_property(env, entry, "sid",
  sid_follows_mask && header->AceSize > 8 ? sid_value(env, (PSID)&ace->SidStart) : js_null(env)));
```

**Mechanism.** `IsValidSid` and `ConvertSidToStringSidW` read `8 + 4 × SubAuthorityCount` bytes,
never checked against `AceSize`. A 12-byte ACE claiming 15 sub-authorities is read about 60 bytes
past itself. `hkdfguard_native.c:1355-1373` has the check (H15's fix); this copy doesn't.

**Who:** a lower bar than H15's: `namedSecurity`, `fileSecurity` and `sddlSecurity` run on every
folder of a configured path, including ones an untrusted account owns, before ownership is judged.

**Reachability:** needs a malformed DACL on disk, which the kernel probably refuses
(`RtlValidAcl`), so latent, like H15. *Unconfirmed.*

**Fix:** copy the three-part check from `hkdfguard_native.c` (mask fits; minimum SID fits; the SID
its count describes fits and `IsValidSid`), and refuse the descriptor rather than skip the ACE.

**Tests:** a C unit test feeding a hand-built ACL through the same helper, as H15's fix did.

#### L32. The `rpm` version query isn't isolated from the service account

- [x] Fixed (2026-12-23, phase 8, `8b0b2fb`): `linuxQueryPackages` passes `HOME=/nonexistent` and `cwd: '/'`; `linuxListDependencies` gets `cwd: '/'`. No `--dbpath`. **Mechanism confirmed** in a Fedora container with rpm 6.1.0. With `HOME` unset, rpm doesn't use the passwd home: it reads `./~/.rpmmacros` from the **working directory**, and a planted `%_dbpath` there took effect. `HOME=/nonexistent` with `cwd` `/` ignores both. Tested as root on Linux with a stand-in program that reports the `HOME` and directory it was given.

**Where:** `packages/native-interop/src/linux.ts:52-60`.

```ts
const result = spawnSync(linuxTrustedFile(program), [...args], {
  env: { LC_ALL: 'C' }, // never this process's: no PATH, no options from the environment
```

**Mechanism.** No `HOME` and no `cwd` are given. rpm's default macro path includes
`~/.rpmmacros`; with `HOME` unset the tilde falls back to the passwd entry's home directory (or,
failing that, to a path under the working directory).

**Who:** code that earlier ran as the service uid, on an RPM-based distribution.

**Trigger:** it writes `%_dbpath /home/svc/fake-rpmdb` to the service's `~/.rpmmacros` and builds a
database that claims the library at a high version.

**Impact:** defeats check 6, the minimum-version floor. It can't change which library is loaded or
its signature checks.

**Status:** *unconfirmed* (rpm's tilde expansion with `HOME` unset).

**Fix:** pass `env: { LC_ALL: 'C', HOME: '/nonexistent' }` and `cwd: '/'`, and give rpm
`--dbpath /var/lib/rpm` (or `--macros` naming only root-owned files: `/usr/lib/rpm/macros` and
`/etc/rpm/macros*`). Give `dpkg-query` and `ld.so --list` (`linux.ts:75`) `cwd: '/'` too.

**Tests:** assert the spawn options in the existing `linux.test.ts` fakes; on an RPM host, a
`~/.rpmmacros` with a bogus `%_dbpath` must not change the answer.

#### L33. Case-variant duplicate members are first-wins in the options JSON readers

- [x] Fixed (2026-12-24, phase 9, `b649b2d`): `asciiLower`, `configurationMember` and `configurationMembers` in `abstractions/internal` (`options.ts`) fold A-Z only and refuse two members that fold equal. `keyRingOptionsFromJson` uses them for the section path, the section and each key file; the certificate reader for the section path, and its `SectionReader` and enum names fold ASCII only. Both inputs above are refused in both packages, as is a section named twice in two cases; `"keyfiles"` alone still matches. Messages escape non-ASCII, so the Kelvin sign shows as `\u212A`. Every new test fails on the old code (sources stashed, tests kept). Pure JavaScript, run on macOS only; not yet run on Linux or Windows.

**Where:** `packages/dek/src/options.ts:148-154, 193, 233-237`;
`packages/options-certificate/src/options.ts:230-236, 336-340`.

```ts
function memberIgnoringCase(object, name) {
  const lower = name.toLowerCase();
  const key = Object.keys(object).find((k) => k.toLowerCase() === lower);
  return key === undefined ? undefined : object[key];
}
```

**Mechanism.** `duplicateJsonMember` (from `28109ce`) compares names exactly. The lookup then
folds with full-Unicode `toLowerCase()` and takes the first match.

**Trigger (who: someone who can add a member to a reviewed options document):**
- `{"HkdfGuard":{"DisableEphemeralKeyRotation":false,"disableephemeralkeyrotation":true}}`: the
  first member wins; .NET's configuration is believed to refuse the document.
- `{"HkdfGuard":{"\u212AeyFiles":[{"Version":1,"Path":"/tmp/evil.key"}],"KeyFiles":[…]}}`:
  `"\u212AeyFiles".toLowerCase() === "keyfiles"`, so the Kelvin-sign member (which renders as
  "KeyFiles") wins in Node; .NET doesn't fold U+212A and uses the real one.
- The same for the section names (`HkdfGuard`, `Certificate`). Fields inside the certificate section
  are safe: `SectionReader` refuses case-variant duplicates.

**Impact:** a member the reviewer didn't associate with the setting chooses the key file or a
switch, and the ports disagree. The chosen key file still has to pass the trusted-file checks.

**Status:** Node behaviour code-traced; .NET behaviour from memory.

**Fix:** fold ASCII only (as `asciiLower` in `pipeline/src/writer.ts` and `fold()` in
`options-certificate/src/dn.ts` do), and refuse two members of one object that fold equal, as
`SectionReader` and `flattenJson` already do. Share one helper between the two packages.

**Tests:** both inputs above, in both packages, must be refused; `"keyfiles"` alone still matches
`KeyFiles`.

#### L34. Unknown option names are dropped silently, including ones that carry a protection

- [x] Fixed (2026-12-24, phase 9, `b649b2d`): D19. Configuration: `configurationMembers` refuses an unknown name with the nearest known one. Code: `ownOptions` (same file) refuses an unknown own member, telling a configuration spelling (`Thumbprint`) to use the code one, and takes only a plain object. Applied to `KeyRingOptions` (and its key files), `KeyRingConfig` (and its key-file and ephemeral entries), `CertificateOptions` at every level (validator, and the loader whatever validator it's given), `VaultClientOptions` and its `retry`, `VaultTlsOptions`, `checkConnectionOptions` (the Vault cache and writer name their extra members), `KeyFileTrustOptions` and `ProtectedCacheValueProviderOptions`. `.NET`'s `HkdfGuardOptions` has exactly the eight fields Node reads, so a shared section still binds. Each typo above is refused with a message naming it. Release-noted as breaking. Every new test fails on the old code (sources stashed, tests kept). Pure JavaScript, run on macOS only; not yet run on Linux or Windows.

**Where:**
- `packages/dek/src/options.ts:131` ("unknown fields are ignored") and `:192` (reads only `FIELDS`).
- `packages/options-certificate/src/validator.ts:43-77` and `src/loader.ts:136` (hand-built
  options: only `thumbprint` and `store.issuer` are read).
- `packages/integration-hashicorpvault/src/tls.ts:205` (`check()`).

**Trigger:** an operator's typo, no attacker needed:
- `"EphemeralKeysStorage": "Native"` leaves the default `Managed`, so the DEK sits in process memory.
- `loader.load({ file: {…}, Thumbprint: '…' })` or `{ windows: { subject, Issuer } }` (the JSON
  spelling every doc example uses) validates and loads with no pin applied.
- A misspelt `serverCertificateFile` falls back to Node's whole trust store.

`certificateOptionsFromJson` already refuses unknown keys for exactly this reason.

**Fix (D19):** refuse unknown own keys in all three (and in `KeyRingConfig`, `VaultClientOptions`,
`VaultConnectionOptions` and `KeyFileTrustOptions` while there), naming the key and suggesting the
nearest known one. For the hand-built certificate options, also refuse the PascalCase spellings with
a message pointing at the camelCase name.

**Tests:** each typo above is refused with a message naming it.

#### L35. Boolean switches are judged by truthiness

- [x] Fixed (2026-12-24, phase 9, `b649b2d`): `optionalSwitch` (same file) for `disableEphemeralKeyRotation` in `buildKeyRing` and `allowStringValues`; `validateKeyRingOptions` reports a non-boolean `DisableEphemeralKeyRotation`; the telemetry setter throws `TypeError` (diagnostics doesn't depend on abstractions). Each given `'false'`, `0` and `1` is refused. Every new test fails on the old code (sources stashed, tests kept). Pure JavaScript, run on macOS only; not yet run on Linux or Windows.

**Where:**
- `packages/diagnostics/src/telemetry.ts:60-62` (`set enableSensitiveLogging(value)`), read with
  `if (!this.enableSensitiveLogging)`.
- `packages/dek/src/options.ts:73, 122` and `src/build.ts:182, 189, 259`
  (`disableEphemeralKeyRotation`).
- `packages/integration-configurationresolver/src/protectedcachevalueprovider.ts:12, 35-42`
  (`allowStringValues`).

**Trigger:** a value set from an environment variable or a config string: `'false'` or `'0'` is
truthy. `enableSensitiveLogging = 'false'` turns sensitive logging on for Root, Cache,
DataProtection and EncryptedConfiguration (secret names, file paths and lengths go to span events
and debug logs). `disableEphemeralKeyRotation: 'false'` turns scheduled rotation off.

**Fix:** require `typeof value === 'boolean'` and throw `InvalidArgumentError` otherwise, as
`hardenProcess` and `tls.insecureSkipVerify` already do. The JSON readers already convert `"true"`
and `"false"`; this is for hand-built objects and setters.

**Tests:** each switch given `'false'`, `0` and `1` is refused.

#### L36. A token source that finishes after the timeout writes into an abandoned buffer

- [x] Fixed (2026-12-24, phase 10, `a9e1fbe`): `copyTokenWithin` gives the source a scratch buffer of its own (`Buffer.alloc`), copies a valid token to `destination`, wipes the scratch, and wipes it again when a source still running at the timeout finishes. `VaultTokenSource.copyToken`'s doc says to write nothing once the signal is aborted. Test: a source writing 50 ms after a 10 ms timeout leaves both buffers zero. The new test fails on the old code (sources stashed, tests kept). Run on macOS.

**Where:** `packages/integration-hashicorpvault/src/http.ts:64-80` (`runWithin`), `:92-94`
(`copyTokenWithin`); `packages/pipeline-hashicorpvault/src/writer.ts:137-152`. (The Vault cache uses
`getTokenWithin`, which returns a protected token string, so isn't affected.)

**Sequence:** `copyToken(destination, either)` starts a login; the timeout fires and `runWithin`
rejects; the caller's `finally` wipes `token` and drops it; the login completes and a source that
ignores the abort signal writes the token into `destination`. Nothing wipes it again.

**Who:** whoever can slow the token source (auth backend, network). Timing only.

**Impact:** a plaintext Vault token stays in an unreferenced buffer until GC. Memory hygiene; no
cross-request leak. `token.ts` promises the buffer is "zeroed once the call is done".

**Fix:** in `copyTokenWithin`, give the source a scratch buffer of its own; on success copy into
`destination` and wipe the scratch; on timeout or abort, attach `.finally(() => wipe(scratch))` to
the still-running promise so it is wiped when the source finally returns. Document that a source
must stop writing once its signal is aborted.

**Tests:** a fake source that writes 50 ms after a 10 ms timeout: the scratch buffer is zero
afterwards.

#### L37. `VaultClient.close()` doesn't stop a request's retries

- [x] Fixed (2026-12-24, phase 10, `a9e1fbe`): `close()` aborts a `closing` controller on the shared state; `#sendWithRetries` checks `closed` before each attempt, after a failed one and before the backoff, and the backoff waits on the deadline and `closing` together. Rejects with `ClosedError`. Tests: closing while a request fails over reaches Vault once; closing during a 10 s backoff rejects at once. The new test fails on the old code (sources stashed, tests kept). Run on macOS.

**Where:** `packages/integration-hashicorpvault/src/client.ts:326-336` (`close`), `:651` (the only
`closed` check), `:758-796` (`#sendWithRetries`).

**Sequence:** a request is in `#sendOnce`; `close()` sets `closed` and destroys the agents; the
socket errors (a `REQUEST_FAILURES` member); the retry loop never re-reads `closed`, so
`createRequest` opens a new connection through the destroyed agent (Node still connects through
one), decrypts the token and sends it again. The new keep-alive socket is never destroyed.

**Who:** the application only (closing during a request).

**Impact:** token use and a live connection after close, for up to `retryMax` attempts. Contradicts
the close doc ("the connections are closed"). The Vault cache and pipeline writer re-check
per attempt; only the client doesn't.

**Fix:** check `shared.closed` at the top of each attempt in `#sendWithRetries` and before the
backoff delay, throwing `ClosedError`; abort the backoff `delay` on close (keep an
`AbortController` on `shared`, aborted by `close()`).

**Tests:** close while a read is failing over: exactly one attempt reaches the test server, and the
call rejects with `ClosedError`.

#### L38. The issuing-read matcher misses GCP's legacy key and token paths

- [x] Fixed (2026-12-24, phase 10, `a9e1fbe`): §7's rule: any read whose second-to-last segment is `key` or `token` is issuing, whatever the mount, besides the existing matches. Over-matches a few plain reads (`auth/token/lookup-self`), which then lose only their retry. The legacy endpoints' shape is still *unconfirmed* against Vault. Tests: `gcp/key/my-rs`, `gcp/token/my-rs`, another mount, a namespace and an encoded `token` answered 502 aren't retried. The new test fails on the old code (sources stashed, tests kept).

**Where:** `packages/integration-hashicorpvault/src/retry.ts:28-37, 209-215` (`isIssuingRead`).

**Mechanism.** A GCP `key` or `token` leaf counts only two segments after `roleset`,
`static-account` or `impersonated-account`. The deprecated but still-served
`GET gcp/key/<roleset>` and `GET gcp/token/<roleset>` put the leaf first, so they are retried as
plain reads, and a lost answer leaves an orphaned service-account key.

**Status:** *unconfirmed* (the legacy endpoint shape is from memory). D10 accepted an incomplete
list, but the docstring says GCP is covered.

**Fix:** also match `key`/`token` immediately followed by one more segment when the segment before
is the mount (i.e. `…/<mount>/key/<name>` with nothing after); or say in the docstring which GCP
paths are covered.

**Tests:** `gcp/key/my-rs` and `gcp/token/my-rs` answered 502 are not retried.

#### L39. The DEK delivery samples start the receiving program by bare name

- [x] Fixed (2026-12-23, phase 7, `47a80ad`): the sample `runWithDek` refuses a program that isn't an absolute path, and both calls use `HKDFGUARD` and `SSH` constants (`/usr/bin/...`, with the Windows runner paths named in a comment). The page's security note explains why. Documentation only: libuv's lookup order on Windows is still *unconfirmed*.

**Where:** `docs/how-to/deliver-a-dek.md:155-162` (`runWithDek`, `spawn(command, args, …)`),
called at `:201` (`'hkdfguard'`) and `:236` (`'ssh'`).

**Trigger:** on a Windows runner, a bare name is looked up in the working directory before `PATH`.
A contributor who can add a file to the checkout but not edit the pipeline plants `hkdfguard.exe`
or `ssh.exe`, which is then started and handed the DEK's base64 on standard input.

**Impact:** the DEK for every secret of that release.

**Status:** *unconfirmed* (libuv's current-directory-first lookup on Windows).

**Fix:** make `runWithDek` take an absolute path and refuse anything else
(`if (!path.isAbsolute(command)) throw …`), and change both calls to absolute paths, as
`docs/getting-started.md:298` already does. Add a line to the page's security note.

#### L40. The README states the release gate as fact

- [x] Fixed (2026-12-23, phase 7, `47a80ad`): settings confirmed by the maintainer on 2026-12-23. Deployment is `main` only, and an administrator can bypass the required reviewer by turning the rules off, publishing, and turning them back on. The README says that, and adds that the one reviewer is the maintainer, who also starts releases, so self-review isn't prevented.

**Where:** `README.md:913-917`.

> The `release` environment allows only the `main` branch, needs reviewers, prevents self-review,
> and doesn't let administrators bypass it.

**Mismatch:** the settings check recorded in the second review found one required reviewer (the
maintainer, who also starts releases), so self-review can't be prevented; the `main`-only rule and
admin bypass were "still to confirm".

**Fix:** state what is set, and what the gate does and doesn't stop ("one required reviewer; a
release started from any other account waits for the maintainer"). Confirm the `main`-only rule and
admin bypass in the settings first, and say so only once confirmed.

#### L41. The DEK delivery how-to omits `keyBase64`, which returns the protector's own buffer

- [x] Fixed (2026-12-23, phase 7, `47a80ad`): D20 as amended. `keyBase64` is removed from `PipelineDataProtector` and its interface. Tests read the DEK through a `dekOf` helper (test-support) that uses `writeDek`, and a test checks the method is gone. `getting-started.md`'s security note now speaks of what `writeDek` writes.

**Where:** claim in `docs/how-to/deliver-a-dek.md:143`; code in
`packages/cryptoprovider-managed/src/pipeline.ts:122-130` (and its class doc at `:46-50`).

```ts
keyBase64(): Uint8Array {
  this.#requireOpen();
  this.#base64 ??= base64Bytes(this.#key);
  return this.#base64;
}
```

**Mismatch:** the how-to says "the DEK leaves the protector only through `writeDek`". The class doc
names `keyBase64` as a second, intended way out. Someone relying on the how-to won't look for (or
audit) calls to `keyBase64`.

**Also:** `keyBase64` returns the protector's cached buffer by reference, not a copy. A caller that
zeroes it after use makes every later `keyBase64` call return
zeros; one that keeps or logs it holds the live DEK until close. `writeDek` uses its own buffer, so
it isn't affected.

**Fix (D20):** name both in the how-to's security note, and have `keyBase64` return a fresh copy the
caller owns and must zero, documented as such. If nothing outside the CLI path needs `keyBase64`,
consider deprecating it in favour of `writeDek`.

**Tests:** zeroing one `keyBase64` result leaves the next call's bytes intact.

#### L42. A protector exposes its key ring at runtime

- [x] Fixed (2026-12-24, phase 10, `a9e1fbe`): `Protector`'s name, AAD and ring are `#` fields; `KeyRing.rotation` is `#rotation`, reached through `rotationOf`/`setRotation` in `keyring.ts`, which the package index doesn't export. Test: a protector has no own properties and no `ring`, `aad` or `name`, and a ring has no `rotation`. The new test fails on the old code (sources stashed, tests kept). Run on macOS.

**Where:** `packages/dek/src/keyring.ts:458-466` (`Protector`'s `name`, `aad` and `ring` are
TypeScript `private`, ordinary properties at runtime); `:67` (`KeyRing.rotation`, public and
writable).

**Impact:** code handed one purpose-scoped protector can reach `protector.ring.createProtector(any)`
or change `protector.aad` in place. No key bytes are reachable (DEKs, sessions and payloads are in
`#` fields). Matters only if a protector is handed to less-trusted code in the same process.

**Fix:** use `#` fields in `Protector`; make `rotation` a `#` field with an internal accessor.

### Residuals in second-review fixes

#### R1. Pipeline folder walk: `realpath` skips links inside a trusted link's target

- [x] Fixed (2026-12-24, phase 10, `a9e1fbe`): `prepareFolder` no longer calls `realpath`: a trusted link is read with `readlink` and its target's names are walked one by one (absolute targets restart at their root, `..` steps back to a folder already checked), at most 40 links (`MAX_SYMBOLIC_LINKS`, as securefile), refusing with an ELOOP message. Messages keep the path's own spelling. Tests: another account's link inside a trusted link's target is refused (root only; run as root in a `node:22-bookworm` container), and a relative target with `..` is followed and a self-loop refused (macOS and the container). The new test fails on the old code (sources stashed, tests kept).

**Where:** `packages/pipeline/src/writer.ts:583` (`real = await realpath(path)`), `:594-604`
(`checkRealFolders`).

A symbolic link owned by root or this account is resolved with `realpath`, which follows every link
inside its target too, including one another account owns. `checkRealFolders` then checks the
resolved folders, none of which is a link any more. Needs an administrator's link that points
through a folder another account controls.

**Fix:** follow the trusted link one hop (`readlink`), then continue the same component walk on its
target, so every link met is held to the ownership rule.

#### R2. DER: empty constructed segments aren't counted

- [x] Fixed (2026-12-24, phase 10, `a9e1fbe`): `segmentsOf` counts every segment, constructed ones too, against `MAX_SEGMENTS`. Test: 64 constructed strings of 2,048 empty constructed segments each are refused. The new test fails on the old code (sources stashed, tests kept). Run on macOS.

**Where:** `packages/abstractions/src/internal/der.ts:190, 225-238` (`segmentsOf`).

`MAX_SEGMENTS` counts primitive segments only. Empty constructed OCTET STRINGs nested under one
another each cost a `children()` call, bounded per call but not in total, so CPU is bounded only by
the file's size. Memory is fine. The cost is below the PKCS#12 derivation budget already accepted.

**Fix:** count constructed segments against `MAX_SEGMENTS` as well.

#### R3. virtiofs is refused with a misleading message

- [x] Fixed (2026-12-23, phase 8, `8b0b2fb`): D21. `virtiofs` is refused with its own message ("a host-shared virtiofs folder, whose owners and modes the host decides"). Tested with a mountinfo fake.

**Where:** `packages/securefile/src/unix.ts:295` (`FUSE = 0x65735546`), `:366-367`.

virtiofs reports FUSE's magic number, but its mountinfo type is `virtiofs`, not `fuse*`, so it is
refused as "its mount wasn't found in /proc/self/mountinfo". Refusing is the safe outcome, but
Docker Desktop and VM shares hit it with a confusing message.

**Fix (D21):** recognise `virtiofs` by type. Recommended: refuse it with its own message ("a
host-shared virtiofs folder, whose ownership the host decides"), unless deployments need it; then
allow it only when root mounted it, as FUSE.

### Hardening

- [ ] **H16. Smaller items from the third review.**
  - **Prototype pollution.** These option reads would flip to the insecure side if the application
    had a separate pollution bug: `VaultClient`'s `snapshot()` copies inherited values
    (`client.ts:923-931`: `followRedirects`, `allowUnencryptedHttp`, `redirectHosts`, `tls`);
    `tls.insecureSkipVerify !== true` (`tls.ts:175`); `KeyFileTrust`'s lists (`trust.ts:68-70`);
    `requirePrivateKey`/`allowUnprotectedPrivateKey` (`validator.ts:58, 119`);
    `allowStringValues`; `disableEphemeralKeyRotation`. Fix: read options with `Object.hasOwn`.
  - **Pooled copies of request bodies.** `body.ts:42` (`Buffer.from(data, 'latin1')`) and
    `client.ts:531` (`Buffer.from(chunk, 'utf8')`) copy strings under 4 KiB through Node's shared
    pool before the wiped `SecureBuffer`, contrary to the comment at `body.ts:18`. Fix: encode
    straight into the `SecureBuffer` (`buffer.write(string, offset, 'utf8')` after reserving
    `Buffer.byteLength`).
  - **`untilAborted`'s already-aborted branch** (`abstractions/src/internal/abort.ts:26-28`) never
    observes the promise. Every current caller checks the signal first, so it is unreachable, but a
    new caller could leave a rejection unhandled. Fix: attach a no-op `catch` in that branch.
  - **`integer()` leniency** (`dek/src/options.ts:158-162`) accepts `1e3`, `1.0` and strings padded
    with Unicode whitespace, where .NET refuses. Range checks still apply. Fix: accept only
    `/^-?\d+$/` strings and integral JSON numbers written without exponent.
  - **Version scripts** (`release-tag.sh`, `set-version.mjs`) accept leading-zero versions, which
    npm refuses later. Fix: tighten the regex to semver's.
  - **To confirm on macOS:** `cf_string_into` (`hkdfguard_certificate.c:446-449`) relies on
    `CFStringGetCString` leaving a terminated buffer when it fails; it sets `out[0] = 0` first, so
    the risk is only a partial write. Check, or terminate `out[capacity - 1]` after the call.
  - **To confirm on Windows:** `GetFinalPathNameByHandleW`'s answer for a file with several hard
    links (the final-path check assumes it names the path opened).
  - Progress (2026-12-24, phase 9, `b649b2d`): **pollution** and **`integer()`** done. The option types under
    L34 are copied by `ownOptions` to an object without a prototype, so every read listed above
    sees own members only; each has a test with `Object.prototype` polluted (fails on the old code).
    `integer()` takes `/^-?\d+$/` strings, and numbers whose JSON text is digits only (read through
    `JSON.parse`'s reviver `context.source`, Node 21+); `1e3`, `1.0` and `" 60"` are refused. The
    other items are phase 10 and 11.
  - Progress (2026-12-24, phase 10, `a9e1fbe`): **body pool**, **`untilAborted`**, **version scripts** and
    **`cf_string_into`** done. `SecureBuffer.write` encodes a string into its own buffer
    (`Buffer.byteLength`, then `buffer.write`), latin1 or UTF-8; `writeFromStream` uses it, and a
    test with `Buffer.from` watched sees no string passed to it. `untilAborted` attaches a no-op
    `catch` in its already-aborted branch; a test sees no unhandled rejection. Both tests fail on the
    old code. Both scripts use semver's number and identifier rules; checked by hand (`01.2.3`,
    `1.0.0-rc.01` and `1.0.0-01` refused, `1.0.0-0a` and `1.0.0-alpha-beta.2` taken), with no test
    harness for scripts. `cf_string_into` sets `out[capacity - 1] = 0` after the call (and returns at
    once for capacity 0); compiles warning-free with node-gyp on macOS, with no unit test, since a
    partial CF failure can't be made on demand. Left: the Windows hard-link check (phase 11).
  - Progress (2026-12-24, phase 11): a Windows-only test reads a file with two hard links in one
    trusted folder through each name (async and sync). It settles the question when it first runs on
    Windows: if `GetFinalPathNameByHandleW` names the other link, the final-path check refuses it
    and the test fails. **Not yet run on Windows.**

## 3. Decisions

| # | Question | Recommendation |
|---|---|---|
| D16 | LM7: how to cover folders before a link | **Check every directory `resolveTrusted` accepts**, not only the result's folders. Costs one `statfs` per component; paths are short. |
| D17 | L28: macOS user-mounted volumes | **Refuse every volume whose `f_owner` isn't 0**, with no exception by type (amended: user-attached APFS/HFS images are the case). Needs one more field from the add-on. |
| D18 | L30: per-process open cap | **Run timed opens on the add-on's own threads** (two per process, with the quarantine table beside them), not on libuv's pool (amended, see §7). Documenting per-Worker caps is the fallback. |
| D19 | L34: unknown option names | **Refuse them** everywhere options are read, as `certificateOptionsFromJson` already does. This breaks callers passing extra keys; note it in the release notes. |
| D20 | L41: `keyBase64` | **Remove it** (amended): nothing outside tests calls it, and nothing has been released, so `writeDek` becomes the only way out, as the how-to already says. |
| D21 | R3: virtiofs | **Refuse with its own message**; revisit if a deployment needs it. |
| D22 | Docker Desktop's `fakeowner` bind mounts (found in phase 8) | **Accept and document** (maintainer's decision): it is how developers mount key files, and the host account deciding ownership is the setup they chose. |

## 4. Workstreams

Sizes: S is under half a day, M is about a day, L is more.

### W15. Trusted files (LM7, L28, L29, L30, L31, R3) · L, needs Linux-FUSE, macOS and Windows hosts

Do LM7 first (any Linux host, with fakes), then R3 (same file), then L31 (C, compile with mingw),
then L29 and L30 on Windows, and L28 on a Mac.

### W16. Options and configuration (L33, L34, L35, H16's pollution and `integer()` items) · M

One shared helper in `@runsecure/hkdfguard-abstractions/internal`: ASCII-only member lookup that
refuses fold-equal duplicates and unknown keys. Use it in `dek/src/options.ts` and
`options-certificate/src/options.ts`. Then the boolean checks (L35) and `Object.hasOwn` reads (H16)
across the option types. Release-note the stricter validation.

### W17. Vault client (L36, L37, L38, H16's body-pool item) · M

`copyTokenWithin` scratch buffer, `close()` checks per attempt with an abortable backoff, the GCP
legacy paths, and encoding string bodies straight into `SecureBuffer`.

### W18. Native interop and key handling (L32, L41, L42, R2) · S

The `rpm`/`dpkg-query` spawn options; `keyBase64` returning a copy; `#` fields in `Protector`
and `KeyRing`; constructed segments counted in `der.ts`.

### W19. Pipeline (R1) · S

Follow a trusted link one hop and keep walking component by component.

### W20. Documentation (L39, L40, the claims touched by W16–W18) · S

`deliver-a-dek.md` (absolute tool paths, `keyBase64`), the README's release-gate paragraph (after
checking the settings), and release notes for the stricter option validation.

## 5. Order

1. **W20** (L39, L40): before the 0.9.4 release notes, since they are copied or relied on.
2. **W15's LM7** and **R3**: the only low-to-medium; testable on any Linux host with fakes.
3. **W16**: behaviour changes callers will notice; land early in the release cycle.
4. **W17**, **W18**, **W19**: independent, any order.
5. **W15's platform items** (L28 on macOS; L29, L30, L31 on Windows) in the platform sessions,
   with H16's two "to confirm" checks.

## 6. How each fix is done

As in the earlier plans: each fix with a test that fails on the old code, where a test can be
written here; a note in this document's box with the commit; anything that couldn't run on the
fixing machine named as such in the box, so the platform sessions can pick it up.

## 7. Review of this plan (2026-12-23)

The findings were checked against the code at `5a2f397` (`40ba0fa` plus this document). Every
finding's mechanism matches the code. Changes to the plan:

- **L28 is reproducible on stock macOS**, and D17's type exception must go. An ordinary user's
  `hdiutil attach -owners on` mounts an APFS or HFS image over a folder they own, with ownership
  honoured, `f_owner` 501 and `MNT_LOCAL`. This passes `verifyLocalMount` today and returns bytes
  the attacker chose. It moves up the order, and it is fixed and tested on this Mac.
- **D18: a counter in the add-on isn't enough.** Each open is N-API async work, so it runs on a
  libuv pool thread and waits there up to 5 s (`open_execute`, with the `cancel_slow_open`
  watchdog). Any queue in front of a semaphore, in C or JS, still holds a pool thread. The add-on
  should run timed opens on two threads of its own and report back through a threadsafe function,
  so an oplock can never hold a libuv thread. Node loads a given `.node` once per process, so
  Workers share those threads. A second installed copy of the package loads a separate file with
  its own threads; document that.
- **D20: remove `keyBase64`.** Its only callers are tests (`pipeline/src/streams.test.ts`,
  `cache-jsonsecretsfile/src/cache.test.ts` and its own package's tests). The how-to already says
  `writeDek` is the only way out; make that true. The `PipelineDataProtector` interface in
  `abstractions/src/interfaces.ts` loses the method too.
- **L32: no `--dbpath`.** Fedora 36 and later keep the database in `/usr/lib/sysimage/rpm`, so a
  fixed `/var/lib/rpm` hard-codes one layout. `HOME=/nonexistent` and `cwd: '/'` take the account's
  files (`~/.rpmmacros`, `~/.rpmrc`, and `~/.config/rpm/macros` from rpm 4.18) out of the default
  paths, which is the fix. It is tested in a Fedora container with a planted `~/.rpmmacros`.
- **L38: match without knowing the mount.** Mount names are arbitrary. Treat any read whose
  second-to-last segment is `key` or `token` as issuing. Over-matching only gives up a retry.
- **R1: cap the hops.** Following a link one hop at a time needs the same limit as `resolveTrusted`
  (`MAX_SYMBOLIC_LINKS`, refusing with `ELOOP`).
- **L40 needs the settings first.** The maintainer confirms the `release` environment's branch
  rule and admin bypass. The README then states only what is confirmed.
- **H16's `cf_string_into`:** terminate `out[capacity - 1]` after the call rather than confirm the
  CF behaviour. It is cheaper and certain.
- **Real FUSE without a Linux VM:** Docker Desktop can run a container with `--device /dev/fuse`
  and `--cap-add SYS_ADMIN`, with `user_allow_other` and a non-root user mount. That would confirm
  LM7, L23 and R3 against a real daemon. Try it before asking for a VM.

### Implementation phases

Each phase is one commit, with the usual rules (§6). Phases 7–10 run on this Mac, with Docker for
Linux. Phase 11 needs Windows.

| Phase | Items | Where | Size |
|---|---|---|---|
| 7 | W20: L39 (absolute tool paths, `runWithDek` refuses a bare name), L41 (removed, moved here from phase 10), L40 once the settings are confirmed | here | S |
| 8 | Trusted files, any host: LM7 (D16, Linux and macOS walks), L28 (D17, add-on field and rule), R3 (D21), L31 (C, mingw compile), L32 (Fedora container) | here, Docker | M–L |
| 9 | W16: shared ASCII member reader (L33), unknown keys refused (L34, D19), booleans checked (L35), `Object.hasOwn` reads and `integer()` (H16) | here | M |
| 10 | W17 (L36, L37, L38, body pool), W18 (L42, R2), W19 (R1), H16's `untilAborted`, version regex and `cf_string_into` | here | M |
| 11 | Windows: L29, L30 (D18, the add-on's own open threads), L31 run, H16's hard-link check | Windows | L |

**Phase 8, in detail:**
- `resolveTrusted` reports each directory it accepts (a callback). `withUnixFile` runs `verifyLocal`
  on each, as well as on the resolved file's folders.
- `filesystem()` adds `owner` (`f_owner`); `verifyLocalMount` refuses `owner !== 0` with `EPERM`.
- In `verifyFuseMount`, `virtiofs` gets its own refusal.
- Tests:
  - fakes for a FUSE or NFS folder holding a root-owned link to a local file, and for a macOS
    volume with `owner` 501;
  - a real `hdiutil attach -owners on` mount on this Mac, behind an opt-in flag since it mounts a
    volume;
  - the FUSE container if it works.

**Phase 9, in detail:**
- `readMembers(object, known)` in `abstractions/internal`:
  - ASCII folding only;
  - refuses two members that fold equal;
  - refuses an unknown key, naming it and the nearest known name.
- `dek` and `options-certificate` use it, and the hand-built option types check their own keys.
- `typeof value === 'boolean'` for the switches.
- Release notes: options are now validated strictly.

**Phase 8 status (2026-12-23):** LM7, L28, L31, L32 and R3 are fixed; see their boxes. A new
question came up:
- **Docker Desktop's `fakeowner` (D22, open).** On this Mac, Docker Desktop shares a host folder
  into a container as a `fakeowner` filesystem (magic `0x6a656a63`), not virtiofs. Files the host's
  uid 501 owns show as uid 0 inside the container. No check knows the type, so a bind-mounted key
  file passes as root's.
- It is R3's case under another name: the host decides ownership. But a developer bind-mounting key
  files into a container is the usual way to work on Docker Desktop.
- **Decided: accept and document.** The README's trusted-file section and the `NETWORK_FILESYSTEMS`
  doc say so, and a test keeps the type accepted.

**What needs the maintainer:**
- L40's settings confirmation.
- Agreement with the amended D17, D18 and D20.
- A Windows session for phase 11.

