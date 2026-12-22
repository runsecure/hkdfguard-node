# AEAD session vectors

`aead-sessions-v1-vectors.json` is copied unchanged from `hkdfguard-native-linux`,
`docs/specs/aead-sessions-v1-vectors.json`, as of commit
`e36006ea1d27767c93f0677169280f76be8aed29` (2026-12-16, "Feature/native decrypt (#62)").
It is byte-identical to the copy in `hkdfguard-dotnet`
(`test/HkdfGuard.CryptoProvider.Managed.Test/Vectors/`).

Never edit it (native spec aead-sessions-v1 §1.1). If the native repository changes the vectors,
copy the new file over this one and update the commit above.

Used by the managed provider's tests (hkdfguard-dotnet `docs/specs/native-integration-v1.md` §14.2):
the ChaCha20-Poly1305 key derivation must reproduce `chachapoly_key`, every `valid` vector must
decrypt, and every `invalid` vector must fail.
