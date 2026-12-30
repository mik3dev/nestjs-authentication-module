---
"@mik3dev/auth-crypto": patch
"@mik3dev/nestjs-auth": patch
---

- `StaticKeyStore` and `MemoryKeyStore` can hold one active key per algorithm, for example Ed25519 for access tokens and RS256 for OpenID Connect ID tokens, in one JWKS. `getActiveSigningKey(alg)` returns the key of one algorithm; without an argument it returns the default key, the first active one listed, which signs the access tokens. `MemoryKeyStore.generate` takes a list in `alg` and rotates every algorithm together.
- **Changed:** two active keys of different algorithms no longer fail boot. When you move to another algorithm, set the old key to `retiring`, or the first one listed keeps signing. With several active keys, the issuer logs at boot which one signs the access tokens.
- `KeyStore.getActiveSigningKey` has an optional `alg` parameter. A store of your own still compiles and works. Make it reject an algorithm that it does not have.
- `@mik3dev/nestjs-auth` re-exports `signJwt` and `SignOptions`, for ID tokens.
- `importKey` and the key stores take a PEM private key as bytes (`Uint8Array`), so a key opened with `auth-envelope` can be zeroed after the import. The type of `KeyInput.privateKey` is now `string | Uint8Array`: code that reads it as a string needs a check.
