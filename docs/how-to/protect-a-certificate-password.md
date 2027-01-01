# Protect a certificate's password

A PKCS#12 or PEM certificate file's private key is protected by a password, and the password
must not sit beside it in plain text. `hkdfguard protect` wraps the password under the service's
KEK, bound to a secret name, into a file only the native library reads back.
`NativeSecretSource` (`@runsecure/hkdfguard-native`) reads it from there and hands it to
`CertificateOptionsLoader`.

This replaces systemd credentials as a password source. It is **Linux only**: on macOS keep the
certificate in the keychain (`MacOS` in the certificate options), and on Windows in the certificate
store (`Windows`). Neither needs a password, so neither platform's native library has
`hkdfguard protect`, and `NativeSecretSource` throws `UnsupportedPlatformError` there.

## Before you start

- The native HkdfGuard library and `hkdfguard` tool, 0.9.4 or later, on the host.
- A KEK for the service: `sudo hkdfguard provision -sn com.company.orders`.
- An account that may run `protect`: under the production security model, root or a member of
  `hkdfguard-deployers`.
- `@runsecure/hkdfguard-native` and `@runsecure/hkdfguard-options-certificate` in the application.

## 1. Choose a secret name

The secret name is bound into the wrapped password, and the application must give the same one
to read it. It is 1 to 64 characters, each a lowercase ASCII letter, a digit, `.`, `_` or `-`:
`tls-pfx-password`, for example. `isValidSecretName` checks a name against this rule.

Uppercase is refused. The native library binds the exact name, so `NativeSecretSource` refuses an
uppercase name rather than lowercase it. If your configuration's `PasswordSecretName` has
uppercase letters, rename the secret. Lookups ignore ASCII case, so a `PasswordSecretName` of
`TLS-PFX-Password` still finds `tls-pfx-password`.

## 2. Protect the password

On Linux, write the file into the service's folder beneath a key file root, as you would a key
file:

```sh
printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
    -sid tls-pfx-password --secret-stdin \
    -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
```

- The password is 1 to 256 bytes. It is read as it is, with one trailing newline ignored. Add
  `--base64`, and pipe in base64, for a binary password or one that ends in a newline.
- `-g orders` lets the application's group read the file. Without it, only its owner can.
- `protect` writes the file only beneath a `[key_files]` root (by default `/etc/hkdfguard/keys`
  and `/var/lib/hkdfguard/keys`), and the library refuses to read one anywhere else, with
  `FileOutsideRoots` (-40). To keep it elsewhere, list its folder in the policy's
  `[key_files] roots`.

> **Security:** never put the password in a command-line argument, and don't keep it in a shell
> variable longer than the one command. The example's `$PFX_PASSWORD` stands for wherever your
> deployment gets it from; pipe it in from there directly if you can.

`hkdfguard protect --stdout`, which prints the wrapped password for you to store, isn't supported
by `NativeSecretSource`: only a file gets the library's ownership and trust checks.

## 3. Read it in the application

```ts
import { readFileSync } from 'node:fs';
import { NativeSecretSource } from '@runsecure/hkdfguard-native';
import { CertificateOptionsLoader, certificateOptionsFromJson } from '@runsecure/hkdfguard-options-certificate';

const passwords = new NativeSecretSource('com.company.orders', {
  'tls-pfx-password': '/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret',
});

// appsettings.json:
// "Certificate": { "File": { "Path": "/etc/ssl/orders/orders.pfx", "PasswordSecretName": "tls-pfx-password" } }
const options = certificateOptionsFromJson(readFileSync('appsettings.json', 'utf8'), 'Certificate');
const certificate = await new CertificateOptionsLoader({ passwords }).load(options, 'tls');
```

The constructor checks the service name, each secret name, and that each path is fully qualified.
It throws `UnsupportedPlatformError` if this isn't Linux or the installed library can't read
protected secrets. It never reads the files itself. The paths may be given as an object or a `Map`.

Each lookup reads the file through the native library and unwraps the password again, into a
buffer that is zeroed as soon as it has been copied out; the loader zeroes its copy once the
certificate's key is read. Nothing is cached, so a password protected again is picked up at the
next load. A name not in the list reads as missing.

The certificate file itself isn't a key file. `CertificateOptionsLoader` reads it with its own
trust rules (`fileTrust`, a `KeyFileTrust`, administrators only by default), wherever it is. See
[Use certificate options](use-certificate-options.md).

## If something goes wrong

| You see | Cause | Fix |
|---|---|---|
| `NativeKeyError`: wrong service or secret name, or the file was altered | The service or secret name isn't the one given to `protect`, or the file changed | Use the names from `protect`, or protect the password again |
| `KeyFileRefusedError` (`EACCES`), status -40 | The file isn't beneath a `[key_files]` root | Move it beneath one, or list its folder in the policy |
| `KeyFileRefusedError` (`EACCES`), status -39 or -33 | Another account could replace the file, or the application's account can't read it | Protect it again with `-g` and the application's group, in a folder only root or a deployer can write |
| `KeyFileRefusedError` (`ENOENT`) | No file at that path | Check the path given to `NativeSecretSource` |
| `KeyFileRefusedError` (`ERR_HKDFGUARD_INVALID_KEY_FILE`), status -35 | The file was written by an hkdfguard build before 0.9.4's payload change | Protect the password again |
| `InvalidArgumentError` naming the secret name | The name has uppercase letters or other characters the rule refuses | Rename the secret, then protect it again under the new name |
| `UnsupportedPlatformError` | Not Linux, or a native library older than 0.9.4 | Use the OS certificate store on macOS and Windows; upgrade the library on Linux |
