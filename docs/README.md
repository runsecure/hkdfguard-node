# HkdfGuard documentation (Node.js)

Pick the page for what you're doing.

**New to HkdfGuard:** start with [Getting started](getting-started.md). It takes one machine, a
Linux host, a Windows PC or an Apple-silicon Mac, from nothing to encrypting and decrypting with a
key the platform protects (TPM or Secure Enclave), then to a durable key file.

**Running HkdfGuard in production** (installing, provisioning, creating key files): see the
[`hkdfguard` CLI reference](reference/cli.md).

**Getting a pipeline's key to a host** (from any secret store, signed or in plaintext): see
[Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md). It covers the `pipeline-*`
writers, which deliver a store's secrets as encrypted files for `FilePerSecretCache`, or as one
JSON file for `JsonSecretsFileReadOnlyCache`, and can stream either to a remote command over `ssh`.

**Opening a certificate file whose key is password-protected** (Linux): see
[Protect a certificate's password](how-to/protect-a-certificate-password.md).

**Opening a TLS or signing certificate** from the Windows certificate store, a macOS keychain, a TPM
or PKCS#11 token on Linux, or a password-protected PKCS#12 or PEM file: see
[Open a certificate from a store, a provider or a file](how-to/use-certificate-options.md).

**Filling `${name}` templates with secrets** - a connection string, a configuration file - from the
protected caches: see [Resolve configuration templates](how-to/resolve-configuration-templates.md).

**Calling Vault's API** from Node (logging in, managing engines, policies, PKI): see
[Call Vault's API with the HashiCorp Vault client](how-to/use-hashicorp-vault-client.md).

**What's in this release:** see the [release notes](release-notes.md) for 0.9.4's contents and
what a host needs.

**Porting from another HkdfGuard library:** the same pages exist in `hkdfguard-dotnet/docs`, with
the same structure. Everything a value or a key file is made of - the `enc::v<version>::<base64>`
format, the AES-256-GCM and ChaCha20-Poly1305 ciphertext, the purpose and name binding, the native
key files and the `KeyFiles` configuration entry - is byte-identical between the ports, so one
deployment serves them all.

## Map

| Kind | Page | Status |
|---|---|---|
| Tutorial | [Getting started](getting-started.md) | Draft |
| How-to | [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) | Draft |
| How-to | [Protect a certificate's password](how-to/protect-a-certificate-password.md) | Draft (not yet run on Linux) |
| How-to | [Open a certificate from a store, a provider or a file](how-to/use-certificate-options.md) | Draft (macOS keychain steps not yet run on a Mac) |
| How-to | [Resolve configuration templates from protected caches](how-to/resolve-configuration-templates.md) | Draft |
| How-to | [Call Vault's API with the HashiCorp Vault client](how-to/use-hashicorp-vault-client.md) | Draft |
| How-to | [Run the AWS Secrets Manager cache integration tests](how-to/run-aws-secrets-manager-cache-integration-tests.md) | Draft |
| How-to | [Run the Azure Key Vault secret cache integration tests](how-to/run-azure-key-vault-secret-cache-integration-tests.md) | Draft |
| How-to | [Run the Google Secret Manager cache integration tests](how-to/run-google-secret-manager-cache-integration-tests.md) | Draft |
| How-to | [Run the HashiCorp Vault cache integration tests](how-to/run-hashicorp-vault-cache-integration-tests.md) | Draft |
| How-to | Provision a service on each platform | Planned (the test-host scripts under `packages/native-interop/scripts` show each platform's steps) |
| How-to | Rotate keys | Planned (see the README's *Key rotation* section) |
| How-to | Load settings from an `appsettings.json` shared with the .NET port | Planned (see `keyRingOptionsFromJson` in the README) |
| How-to | Troubleshoot | Planned (see [If something goes wrong](getting-started.md#if-something-goes-wrong)) |
| Reference | [`hkdfguard` CLI](reference/cli.md) | Draft (Windows complete; 0.9.4 commands from Linux; macOS pending) |
| Reference | Native status codes | Draft (in the [CLI reference](reference/cli.md#status-codes); full list in `packages/native-interop/src/status.ts`) |
| Reference | `KeyRingOptions` / configuration schema | Planned (the doc comments in `packages/dek/src/options.ts` for now) |
| Reference | API | Planned (generated from the TSDoc comments; each package ships `.d.ts` files) |
| Explanation | Key hierarchy: KEK, wrapped DEK, native sessions, algorithms | Planned (see the README's *Key concepts*) |
| Explanation | Threat model and fail-closed behavior | Planned |
| Explanation | How the native library is verified before loading | Planned (see the README's *The native add-on* and the package comment of `native-interop`) |
| Release notes | [Release notes](release-notes.md): what 0.9.4 contains, and what a host needs | Draft |

## Conventions

- Every code sample in these pages type-checks and runs against the current source on Node.js 22.
  When you change one, run it before committing.
- Facts about the `hkdfguard` tool come from its own `--help` output and observed behavior.
  Anything not yet confirmed is marked **TODO (maintainer)**; search for that string before
  publishing.
- Security rules are stated as rules, at the step where they apply, in a block that starts with
  **Security:**.
