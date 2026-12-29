# Getting started

This tutorial takes one machine from nothing to encrypting and decrypting with a key protected by
the platform: the TPM on Windows and Linux, the Secure Enclave on a Mac. It then replaces that
in-memory key with a durable key file, which is what a real deployment uses.

It takes about 20 minutes. You need one of:

- Windows 10 or 11, or Windows Server 2019 or later, with administrator rights for one step, and
  Visual Studio Build Tools with the "Desktop development with C++" workload.
- macOS 13 or later on Apple silicon, with the Xcode Command Line Tools (`xcode-select --install`).
- Linux (x64 or arm64) with a TPM 2.0, root for the install, and a C compiler.

And, on any of them:

- Node.js 22 or later. 22.18 or later runs the TypeScript in this tutorial directly; on an earlier
  22.x add `--experimental-strip-types` to each `node` command.
- Python 3, which node-gyp uses to compile the native add-on when it is installed.
- The HkdfGuard native package for your platform, **0.9.4 or later**.

On Linux, key files must also go in a folder the native policy allows; step 5 says where. The
[CLI reference](reference/cli.md#linux) covers the Linux tool.

## How the pieces fit

HkdfGuard never holds your master key. There are two keys:

- The **KEK** (key-encryption key) lives in the TPM, or in the Secure Enclave on a Mac. It never
  leaves it. Each KEK is identified by a **service name**, such as `com.example.myapp`.
- A **DEK** (data encryption key) is what actually encrypts your data, with AES-256-GCM or
  ChaCha20-Poly1305. On disk it exists only *wrapped*, encrypted under the KEK. The native library
  unwraps it into its own protected memory and does the encryption there, so your process never
  holds the DEK.

Two separate things are installed:

| Part | Where it comes from | What it does |
|---|---|---|
| The npm packages | `@runsecure/hkdfguard-dek`, `-native` and their dependencies (`-native-interop`, `-abstractions`, ...) | Everything your code calls |
| The native library and its `hkdfguard` tool | The HkdfGuard native package: `%ProgramFiles%\HkdfGuard\v1` on Windows, `/Library/Application Support/HkdfGuard/v1` (or `~/.hkdfguard/v1`) on macOS, `/usr/lib/.../libhkdfguard.so.1` and `/usr/bin/hkdfguard` on Linux | Hold and use the KEK, read key files, and encrypt and decrypt |

`@runsecure/hkdfguard-native-interop` contains a small C add-on, compiled when the package is
installed, that does nothing but load the native library and call it. It loads the library only
from that location, and only after its TypeScript has checked the folder's ownership and
permissions, the library's code signature and its version. It never searches `PATH`,
`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `node_modules` or your application folder.

## 1. Install the native package

**Windows:** run the HkdfGuard installer as an administrator.

> **TODO (maintainer):** give the installer's file name and where to download it, and say whether
> it creates the `HkdfGuardUsers` group.

Check that it installed:

```powershell
Get-AuthenticodeSignature "$env:ProgramFiles\HkdfGuard\v1\HkdfGuard.dll" | Select-Object Status, SignerCertificate
```

`Status` must be `Valid`. When it loads the library, `@runsecure/hkdfguard-native-interop` also
checks whether the signing certificate has been revoked, fetching revocation data if the host can reach it. Only a
definite revocation, or a certificate in this machine's Untrusted Certificates store, stops the load;
an offline host still starts.

**macOS:** install the native package system-wide, to `/Library/Application Support/HkdfGuard/v1`.
(A per-user install at `~/.hkdfguard/v1` is also loaded, but only when there is no system-wide
one and the application calls `allowMacUserInstall()` from
`@runsecure/hkdfguard-native-interop` before it first uses the library. That is for a
developer machine: another process of your account could replace a library in your home folder as
it is loaded. Its home folder is your account's, from the account database; setting `$HOME` doesn't
move it. Either install must be version 0.9.4 or later.) When it loads the library,
`@runsecure/hkdfguard-native-interop` also asks Apple's servers whether the signing certificate or
the notarization has been revoked; only a definite revocation stops the load, and an offline host
still starts. Don't add an ACL entry (`chmod +a`) that lets anyone else write to the install's
folders: the loader refuses it as it would a group- or world-writable folder.

> **TODO (maintainer):** give the package's file name and where to download it.

Check that it installed, with the same requirement the library applies when it loads:

```sh
codesign --verify --strict \
  -R='identifier "libhkdfguard" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "MFW3T8R8J3"' \
  "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib" && echo OK
```

**Linux:** install the `hkdfguard` and `libhkdfguard1` packages, 0.9.4 or later, with your package
manager.

> **TODO (maintainer):** give the packages' file names and where to download them.

On Linux the library isn't code-signed, and the loader checks only where it and its
dependencies were loaded from: root-owned files, in folders only root can write. Nothing at load
time checks what the files contain, so on a production host these checks are required, not
optional. Before installing, check each downloaded package's build provenance:

```sh
gh attestation verify <package file> --repo <the native repository> \
  --signer-workflow <the native repository>/.github/workflows/release.yml --source-ref refs/heads/main
```

0.9.4 was released from its tag: use `--source-ref refs/tags/v0.9.4` for it. Without the workflow and the branch, an attestation made by any
workflow of that repository, on any branch, would pass.

After installing, and again whenever you need to know the host hasn't been tampered with, check the
installed files against the package manager's checksums. Each prints nothing when every file
matches:

```sh
dpkg --verify hkdfguard libhkdfguard1   # Debian, Ubuntu
rpm -V hkdfguard libhkdfguard1          # RPM distributions
```

## 2. Provision a KEK for your service

Choose a service name. It is 1 to 128 ASCII letters, digits or dots, doesn't start with a dot,
and never contains `..`. Reverse-DNS style works well: `com.example.myapp`. Hyphens are not
allowed.

**Windows:** open PowerShell **as administrator** and run:

```powershell
& "$env:ProgramFiles\HkdfGuard\v1\hkdfguard.exe" provision --service-name com.example.myapp
```

This creates the KEK in the TPM. Running it again is safe: if the KEK already exists, the command
only checks that its properties and access list are still correct.

Then let the account your application runs as use the KEK by adding it to the `HkdfGuardUsers`
group:

```powershell
Add-LocalGroupMember -Group HkdfGuardUsers -Member "$env:USERDOMAIN\$env:USERNAME"
```

Sign out and back in, so your session picks up the new group.

> **Security:** add only the accounts that run your application. Any member of the group can use
> every KEK the group is allowed to use.

**macOS:** run, as the account your application will run as (not with `sudo`):

```sh
"/Library/Application Support/HkdfGuard/v1/hkdfguard" provision --service-name com.example.myapp
```

This creates the KEK in the Secure Enclave and prints its **fingerprint**: record it, `wrap` and
`retire` can be told to insist on it. Running it again is safe. The KEK's keychain item is created
in that account's login keychain, so provision as the account that will use it.

> **Security:** in this mode the keychain item's access list names the binary that created it, the
> tool. The binary that uses the KEK from your application is `node` itself, so the first time a
> given `node` executable uses the KEK in a logged-in session - including after every Node.js
> upgrade, or with each version a version manager such as nvm installs - macOS asks whether to
> allow it; choose **Always Allow**. In a session with no UI (ssh, a launch daemon outside a login
> session), the library reports status -18 instead. Run unattended consumers as a LaunchAgent
> inside a logged-in session, with a fixed `node`.


**Linux:** run, as root:

```sh
sudo hkdfguard provision --service-name com.example.myapp
```

This creates the KEK under the TPM. Let the account your application runs as use it as the
native library's [administration guide](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/usage.md)
describes for your distribution.

## 3. Encrypt and decrypt with an in-memory key

Create a project and add the packages:

```sh
mkdir hkdfguarddemo && cd hkdfguarddemo
npm init -y && npm pkg set type=module
npm install @runsecure/hkdfguard-abstractions @runsecure/hkdfguard-dek @runsecure/hkdfguard-native
```

`@runsecure/hkdfguard-native-interop`, which `-native` depends on, compiles its add-on as it
installs; an error from node-gyp here means Python 3 or the C compiler from the list above is
missing.

> **TODO (maintainer):** confirm these package names resolve once they are published. Until then,
> install them from a checkout of `hkdfguard-node` after `npm install` there, by path
> (`npm install ../hkdfguard-node/packages/dek ...`, one path per package).

Write `main.ts`:

```ts
import { wipe } from '@runsecure/hkdfguard-abstractions';
import { buildKeyRing } from '@runsecure/hkdfguard-dek';
import { NativeCryptoProviderFactory } from '@runsecure/hkdfguard-native';

const ring = await buildKeyRing({
  serviceName: 'com.example.myapp',
  cryptoProviderFactory: new NativeCryptoProviderFactory(),
  ephemeralKeyStorage: 'Native',
  ephemeralKeys: [1],
});
try {
  const protector = ring.createProtector('customer-notes');
  const encrypted = protector.encrypt(new TextEncoder().encode('The launch code is 0000'));
  console.log(encrypted);

  const buffer = new Uint8Array(protector.maxDecryptedLength(encrypted));
  try {
    const n = protector.decrypt(encrypted, buffer);
    console.log(new TextDecoder().decode(buffer.subarray(0, n)));
  } finally {
    wipe(buffer);
  }
} finally {
  await ring.close();
}
```

On macOS with a per-user install, call `allowMacUserInstall()` from
`@runsecure/hkdfguard-native-interop` first.

Run it with `node main.ts`. You should see something like:

```text
enc::v1::35zt4fIdLUCinFy3S6/8N1yf53CaMBiU+eRmC2PyVVIJV+LwFzm7Q3xf2sU/JmatNCgp
The launch code is 0000
```

What happened:

- `buildKeyRing` asked the native library to generate a fresh DEK and wrap it under your KEK. The
  ring keeps only the wrapped form, in memory. The plaintext DEK was never on disk, and never in
  your process.
- `enc::v1::...` is the stored form: `v1` is the key version, and the rest is the ciphertext in
  base64. It is the same format the .NET, Java, Python and Go libraries write and read. The key is
  AES-256-GCM, the default; `algorithm: AeadAlgorithm.ChaCha20Poly1305` would make it
  ChaCha20-Poly1305.
- `'customer-notes'` is the protector's **purpose**. It is bound into every value, so a value
  encrypted by one protector never decrypts under a protector with another name.
- The native library re-checks the KEK on a timer, once a minute by default. If the KEK stops
  being available (it was deleted, or your account lost access), encryption and decryption stop
  after three failed checks, with `KeyAccessSuspendedError`, until access returns. The machine's
  HkdfGuard policy sets those numbers, not your code.
- Plaintext travels as a `Uint8Array`, so it can be zeroed: `wipe` clears the buffer when you are
  done. `encrypt` also accepts a `string` for convenience, but a JavaScript string can't be
  cleared from memory, so prefer bytes for anything secret.

**The catch:** an ephemeral key exists only in this process. Run the program again and the first
value can't be decrypted, because that key is gone. That's right for short-lived data such as
session tokens. Data you store needs a key file.

Without `ephemeralKeyStorage: 'Native'`, the ephemeral key is a managed one: a random DEK in your
process's memory, with no KEK. It needs no native library at all (use `ManagedCryptoProviderFactory`
from `@runsecure/hkdfguard-cryptoprovider-managed`), but it is protected only by the process's
memory: a crash dump or debugger that reads your process can read it.

## 4. Understand key files

A **key file** holds one wrapped DEK. It is useless without the KEK, so it is not a secret in the
usual sense, but its permissions still matter. Anyone who can replace it controls the key your
application encrypts new data with.

You create a key file once per release, or per key rotation, with `hkdfguard wrap`. The tool
reads the DEK on standard input, wraps it under the service's KEK, and writes the file so that
only its owner can read and write it. Its `--group` option adds a local group whose members can
read the file too: the group your application's account is in.

Only the native library reads key files. Your application passes it the path; Node never opens
the file. The library refuses a key file another account could have written or replaced (the file
or a folder above it), one reached through a symbolic link, junction or other reparse point, an
8.3 short name or a network, mapped or SUBST drive, one that is the wrong size, and one that holds
what looks like an *unwrapped* key - 32 raw bytes, or their hex or base64. Treat that last one as a
key exposure. It also refuses a key file that isn't beneath one of its policy's **key file roots**.

Where does the DEK come from? In a deployment pipeline, `PipelineDataProtector` generates it in
memory and encrypts your configuration secrets under it. At the end of the pipeline it hands the
same DEK to `wrap`, and nowhere else. This tutorial skips the configuration secrets and only
creates the file. [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) shows the
whole pipeline.

## 5. Create a key file

Add the managed provider, which has the pipeline's protector:

```sh
npm install @runsecure/hkdfguard-cryptoprovider-managed
```

Add `keyfile.ts`. It generates a DEK and writes it to `wrap`'s standard input, from a buffer it
zeroes afterwards:

```ts
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineDataProtector } from '@runsecure/hkdfguard-cryptoprovider-managed';
import { DefaultFormatProvider } from '@runsecure/hkdfguard-dek';

/**
 * Generates a DEK, passes it to the hkdfguard tool's wrap on standard input, and zeroes every copy
 * it controls. group is the local group allowed to read the key file.
 */
export async function createKeyFile(toolPath: string, serviceName: string, keyFilePath: string, group?: string): Promise<void> {
  // The pipeline protector generates the DEK in memory; close() zeroes it.
  const protector = new PipelineDataProtector(new DefaultFormatProvider(), 1, AeadAlgorithm.Aes256Gcm);
  try {
    const args = ['wrap', '--service-name', serviceName, '--key-file-path', keyFilePath, '--dek-stdin'];
    if (group !== undefined) args.push('--group', group);
    const tool = spawn(toolPath, args, { stdio: ['pipe', 'inherit', 'inherit'] });
    const exited = once(tool, 'close');
    // A tool that exits before reading its input breaks the pipe; its exit code says why.
    let writeError: Error | undefined;
    tool.stdin.on('error', (error) => { writeError = error; });

    // The key crosses to the tool as bytes from a buffer zeroed once written, never through a string.
    await protector.writeDek(tool.stdin);
    tool.stdin.end();
    const [code] = await exited;
    if (code !== 0) throw new Error(`hkdfguard wrap exited with code ${code}`);
    if (writeError !== undefined) throw writeError;
  } finally {
    protector.close();
  }
}
```

The key file doesn't record the algorithm. Whatever registers it must name the one its protector
used, here AES-256-GCM.

The key file goes in a folder of its own beneath one of the native policy's key file roots. The
library refuses a key file anywhere else with `FileOutsideRoots` (-40):

- **Windows:** the roots are `HKLM\Software\Policies\HkdfGuard\KeyRootPaths`, by default
  `%SystemDrive%\HkdfGuardKeys`. A folder created directly under `C:\` inherits permissions that let
  every user create entries in it, which the library also refuses, so from an elevated PowerShell
  create it with inherited permissions removed:

  ```powershell
  New-Item -ItemType Directory -Force C:\HkdfGuardKeys\com.example.myapp | Out-Null
  icacls C:\HkdfGuardKeys /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" "HkdfGuardDeployers:(OI)(CI)M"
  icacls C:\HkdfGuardKeys /setowner "*S-1-5-32-544" /T
  ```

  Then make the call from an elevated prompt, or as a member of `HkdfGuardDeployers`. Under the
  production security model, the Windows default, `wrap` refuses any other account, and the
  library doesn't trust a key file that the application's own account wrote. The native library's
  [administration guide](https://github.com/runsecure/hkdfguard-native-windows/blob/main/docs/admin-guide.md#where-to-keep-key-files)
  explains both rules.
- **macOS:** the roots are the policy's `KeyFileRoots`, by default
  `/Library/Application Support/HkdfGuard/keys` (root only) and, while no policy is installed,
  `~/.hkdfguard`. For this tutorial, as the account that provisioned the KEK:
  `mkdir -p -m 0700 ~/.hkdfguard/com.example.myapp`.
- **Linux:** the roots are the policy's `[key_files] roots`, by default `/etc/hkdfguard/keys` and
  `/var/lib/hkdfguard/keys`: `sudo install -d -o root -g hkdfguard-deployers -m 2775 /etc/hkdfguard/keys/com.example.myapp`.

Call it once. On Windows:

```ts
import { join } from 'node:path';
import { createKeyFile } from './keyfile.ts';

await createKeyFile(
  join(process.env.ProgramFiles!, 'HkdfGuard', 'v1', 'hkdfguard.exe'),
  'com.example.myapp',
  'C:\\HkdfGuardKeys\\com.example.myapp\\v1.key',
  'HkdfGuardUsers');
```

On macOS, as the account that provisioned the KEK:

```ts
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createKeyFile } from './keyfile.ts';

await createKeyFile(
  '/Library/Application Support/HkdfGuard/v1/hkdfguard',
  'com.example.myapp',
  join(homedir(), '.hkdfguard', 'com.example.myapp', 'v1.key'));
```

On Linux, as root or a member of `hkdfguard-deployers`, with `'/usr/bin/hkdfguard'`,
`'/etc/hkdfguard/keys/com.example.myapp/v1.key'` and the application's group.

> **Security:** pass the DEK on standard input, as above. Never pass it as a command-line argument
> or an environment variable: process listings, shell history, CI logs and crash dumps record
> those. Don't build it in a PowerShell or Bash variable either, and never read what `writeDek`
> writes into a JavaScript `string` (`TextDecoder`, `Buffer.toString`, a template literal). Those
> can't be cleared from memory. And never store it anywhere else: the key file is its only durable copy.

## 6. Use the key file

Replace the ephemeral key with the key file:

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';

const ring = await buildKeyRing({
  serviceName: 'com.example.myapp',
  cryptoProviderFactory: new NativeCryptoProviderFactory(),
  keyFiles: { 1: { path: keyFilePath, algorithm: AeadAlgorithm.Aes256Gcm } },
});
```

Now values survive a restart: encrypt, run the program again, and decrypt the earlier value.
`buildKeyRing` opens the key file in the native library straight away, so a missing or untrusted
key file fails here, not at the first `encrypt`.

The number you give `keyFiles` is the version that appears as `v1` in every value. When you
rotate, add a `v2.key` as `keyFiles: { 1: ..., 2: ... }`. New values use the highest version, and
older values still decrypt as long as their key file stays registered. Rotate by adding a version:
if you replace a version's key file in place, values the old DEK wrote stop decrypting.

> This step makes the key file the key your program encrypts with, so you can watch a value survive
> a restart. In an application, key files hold what your deployment pipeline encrypted, and are
> read at runtime to decrypt it. For values the application encrypts while it runs, add an
> ephemeral key at a higher version (`ephemeralKeys: [2]`): its encryption budget is counted
> exactly, in the one process that holds it. See the README's *Key concepts*.

On Windows, the native library locks each open key's memory into RAM, 28 KiB per key file or
in-memory key, plus 4 KiB once per process, and Windows limits how much a process may lock by its
minimum working set. The default fits about six keys, and a process that holds more at once fails
with status -118. Before building the ring, call `NativeSessionMemory.reserve(sessions)` from
`@runsecure/hkdfguard-native-interop` with the keys the process holds at once; see the README's
*Locked session memory on Windows*.

How old a DEK may get before it stops encrypting is the native library's policy, not your code's:
its `encrypt_max_age_seconds` and `max_age_seconds` limits, which are unset by default. Past the
first, encrypting throws `EncryptionLimitReachedError` and values under that key file still
decrypt; deploy a new key file at a higher version.

The same settings can come from a file shared with the .NET port: `keyRingOptionsFromJson` reads the
`HkdfGuard` section of an `appsettings.json`, with the same field names (`ServiceName`, `Algorithm`,
`KeyFiles` as `{ Version, Path, Algorithm }`, `EphemeralKeys`, `EphemeralKeyStorage`, ...), and
`keyRingConfigFromOptions` validates it and turns it into the configuration above. A field name it
doesn't know is refused, with the name it was most likely meant to be.

## If something goes wrong

Every error is an `HkdfGuardError` with a stable `code`; test with `instanceof` or on `code`. A
native refusal without an error class of its own is a `NativeKeyError` (`ERR_HKDFGUARD_NATIVE_KEY`)
whose `status` is the native code and whose message includes its meaning. The codes are the same
on every platform (`Status` in `@runsecure/hkdfguard-native-interop`). A key file the native
library refused is a `KeyFileRefusedError`, whose message names the file, the status and its
meaning.

| You see | Cause | Fix |
|---|---|---|
| `NotInstalledError` (`ERR_HKDFGUARD_NATIVE_NOT_INSTALLED`) | The native package isn't installed at its fixed location | Step 1 |
| `UntrustedError` (`ERR_HKDFGUARD_NATIVE_UNTRUSTED`) | The installed library, or a folder above it, failed verification: wrong signature, older than 0.9.4, writable by non-administrators, or (macOS) any `DYLD_*` variable but `DYLD_PRINT_*` is set, or the library depends on an image outside dyld's shared cache, or (Linux) `LD_PROFILE` or `LD_DYNAMIC_WEAK` is | Reinstall the native package, 0.9.4 or later; don't change that folder's permissions; clear the linker variables |
| `UnsupportedPlatformError` (`ERR_HKDFGUARD_NATIVE_UNSUPPORTED_PLATFORM`) | An Intel Mac or an x64 `node` under Rosetta, an unsupported OS, the add-on was never compiled, or the installed library lacks the encrypt and decrypt functions (older than 0.9.4) | Use an arm64 `node` on Apple silicon; install Python 3 and a C compiler, then `npm rebuild @runsecure/hkdfguard-native-interop`; install the native package 0.9.4 or later |
| `NativeKeyError` status `-17` | No KEK is provisioned for this service name | Step 2, with the same service name |
| `NativeKeyError` status `-18` (Windows) | The KEK exists, but this account may not use it | Add the account to `HkdfGuardUsers`, then sign out and in |
| `NativeKeyError` status `-18` (macOS) | The keychain would not answer: locked, no UI session for the access prompt, or the prompt was declined | Run from a logged-in session and choose Always Allow |
| `NativeKeyError` status `-16` or `-11` | The key file was wrapped under a different service's KEK, or altered | Use the service name the file was created with, or restore the file from your deployment artifacts |
| `KeyFileRefusedError` `-32` (`ENOENT`) or `-33` (`EACCES`) | The key file, or a folder in its path, doesn't exist; or this account may not read it | Check the path, and the `--group` it was wrapped for |
| `KeyFileRefusedError` `-39` (`EACCES`) | The key file's path isn't trusted: another account could write or replace the file or a folder above it, or it is reached through a link, junction, short name or network drive | Keep key files in a folder only administrators (or root) and deployers can write, by a real local path |
| `KeyFileRefusedError` `-40` (`EACCES`) | The key file isn't beneath a key file root of the policy | Move it to a folder per service under the root (step 5), or list its folder in the policy |
| `KeyFileRefusedError` `-37` (`ERR_HKDFGUARD_INVALID_KEY_FILE`) | The file holds what looks like an **unwrapped** key | Treat the key as exposed: delete the file, rotate, and wrap a new key file |
| `KeyFileRefusedError` `-35`, `-36` or `-38` (`ERR_HKDFGUARD_INVALID_KEY_FILE`) | The file isn't a key file: wrong size, or not a valid wrapped key. `-35` is also what a key file written before 0.9.4 gives | Check the path; recreate it with `wrap` |
| `AuthenticationFailedError` naming the key version and an algorithm | The value was altered, or was written under another algorithm or DEK | Register the key file with the algorithm its pipeline used |
| `InvalidArgumentError` (`ERR_HKDFGUARD_ALGORITHM_CONFLICT`) | The same key file is registered under both algorithms in one process | Register each key file with the one algorithm its pipeline used |
| `InvalidServiceNameError` | The name breaks the rule in step 2 | Use letters, digits and dots only |
| `KeyAccessSuspendedError` | The KEK stopped answering for three refreshes in a row, and the policy fails closed | Restore access to the KEK; operations resume on the next successful refresh |
| `NativeKeyError` status `-113` naming `max_wrapped_sessions` or `max_sessions` | The process holds more native keys than the policy allows | Lower the ephemeral key retention, or raise the policy's limit above the process's total |
| `NativeKeyError` status `-118` | Windows: the process's minimum working set is too small to lock another key's memory | See step 6 |
| `EncryptionLimitReachedError` naming `encrypt_max_age_seconds` | The key file's DEK is older than the policy allows for encrypting | Wrap a new key file and register it at a higher version (step 6); old values keep decrypting |

## Next steps

- [`hkdfguard` CLI reference](reference/cli.md): every command and option.
- [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md).
- [Protect a certificate's password](how-to/protect-a-certificate-password.md).
- [Process hardening](../README.md#process-hardening): the opt-in `hardenProcess()` call that
  keeps crash dumps, debuggers and other processes of the same user out of your process's memory.
- The README's *Key rotation*, caches and encrypted configuration sections.
