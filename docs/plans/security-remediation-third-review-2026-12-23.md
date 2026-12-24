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
- macOS with macFUSE: L28.
- Windows: L29, L30, L31, and the short-name test for R-items touching `trustedfile.ts`.
- An RPM-based Linux (Fedora, RHEL): L32.
- Everything else can be fixed and tested on any machine.

**Release:** nothing here blocks 0.9.4 on its own, but L40 (the README's release-gate claim) and L39
(DEK delivery samples) are documentation people copy or rely on; fix them before the release notes
go out.

## 2. Findings

### Low to medium

#### LM7. The local-filesystem check skips folders traversed before a symbolic link

- [ ] Fixed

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

- [ ] Fixed

**Where:** `packages/securefile/src/unix.ts:419-435` (`verifyLocalMount`);
`packages/securefile/native/hkdfguard_securefile.c:1023-1042` (`filesystem()`).

**Mechanism.** L23's fix (D12) reads `/proc/self/mountinfo`, so it is Linux-only. On macOS the
add-on reports only `MNT_LOCAL`, `f_fstypename` and `MNT_IGNORE_OWNERSHIP`, and `verifyLocalMount`
refuses only non-local and ownership-ignored volumes.

**Trigger:** on a Mac with macFUSE (or an FSKit user filesystem), an account that owns a folder on
the configured path mounts over it with `-o local` and a daemon reporting uid 0, 0644, no ACL. The
daemon's bytes are returned as trusted.

**Status:** *unconfirmed* (macFUSE's `local` option and `allow_other` rules).

**Fix (D17):** have `filesystem()` also return `statfs.f_owner`, and refuse a volume whose owner
isn't 0 unless it is a known system filesystem (`apfs`, `hfs`). Alternatively refuse the
`macfuse`/`osxfuse`/`fskit` type names outright. Recommended: the `f_owner` rule, which also covers
other user-mounted volumes.

**Tests:** unit tests with a fake `filesystemOf` reporting `f_owner` 501 and 0; on a Mac with
macFUSE, a real user mount.

#### L29. Windows: short-name expansion still walks through a link before the folder check

- [ ] Fixed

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

- [ ] Fixed or documented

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed or documented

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed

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

- [ ] Fixed or accepted

**Where:** `packages/dek/src/keyring.ts:458-466` (`Protector`'s `name`, `aad` and `ring` are
TypeScript `private`, ordinary properties at runtime); `:67` (`KeyRing.rotation`, public and
writable).

**Impact:** code handed one purpose-scoped protector can reach `protector.ring.createProtector(any)`
or change `protector.aad` in place. No key bytes are reachable (DEKs, sessions and payloads are in
`#` fields). Matters only if a protector is handed to less-trusted code in the same process.

**Fix:** use `#` fields in `Protector`; make `rotation` a `#` field with an internal accessor.

### Residuals in second-review fixes

#### R1. Pipeline folder walk: `realpath` skips links inside a trusted link's target

- [ ] Fixed

**Where:** `packages/pipeline/src/writer.ts:583` (`real = await realpath(path)`), `:594-604`
(`checkRealFolders`).

A symbolic link owned by root or this account is resolved with `realpath`, which follows every link
inside its target too, including one another account owns. `checkRealFolders` then checks the
resolved folders, none of which is a link any more. Needs an administrator's link that points
through a folder another account controls.

**Fix:** follow the trusted link one hop (`readlink`), then continue the same component walk on its
target, so every link met is held to the ownership rule.

#### R2. DER: empty constructed segments aren't counted

- [ ] Fixed or accepted

**Where:** `packages/abstractions/src/internal/der.ts:190, 225-238` (`segmentsOf`).

`MAX_SEGMENTS` counts primitive segments only. Empty constructed OCTET STRINGs nested under one
another each cost a `children()` call, bounded per call but not in total, so CPU is bounded only by
the file's size. Memory is fine. The cost is below the PKCS#12 derivation budget already accepted.

**Fix:** count constructed segments against `MAX_SEGMENTS` as well.

#### R3. virtiofs is refused with a misleading message

- [ ] Fixed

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

## 3. Decisions

| # | Question | Recommendation |
|---|---|---|
| D16 | LM7: how to cover folders before a link | **Check every directory `resolveTrusted` accepts**, not only the result's folders. Costs one `statfs` per component; paths are short. |
| D17 | L28: macOS user-mounted volumes | **Refuse a volume whose `f_owner` isn't 0**, apart from the system's own APFS/HFS volumes. Needs one more field from the add-on. |
| D18 | L30: per-process open cap | **Move the cap and quarantine into the add-on**, one table per process. Documenting per-Worker caps is the fallback. |
| D19 | L34: unknown option names | **Refuse them** everywhere options are read, as `certificateOptionsFromJson` already does. This breaks callers passing extra keys; note it in the release notes. |
| D20 | L41: `keyBase64` | **Return a copy the caller owns**, and name it in the how-to beside `writeDek`. Deprecating it is the stronger option if nothing but the CLI path uses it. |
| D21 | R3: virtiofs | **Refuse with its own message**; revisit if a deployment needs it. |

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
