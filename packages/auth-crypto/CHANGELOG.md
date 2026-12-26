# @mik3dev/auth-crypto

## 1.0.0-alpha.4

### Patch Changes

- 305aa9b: API review before `1.0.0`. Breaking since `1.0.0-alpha.3`: `importKey`, `StaticKeyStore.create`, `MemoryKeyStore.generate`, `RemoteJwks`, `signJwt` and `verifyJwt` reject unknown fields and options with a `KeyError` that names them, and `DEFAULT_ALGORITHM`, `MIN_RSA_MODULUS_LENGTH` and `RECOMMENDED_RSA_MODULUS_LENGTH` are no longer exported.

## 1.0.0-alpha.3

### Patch Changes

- e4fc227: Require `jose` `^6.3.1` (the version CI already resolves).

## 1.0.0-alpha.2

### Patch Changes

- b7c729c: Update jose to 6.3.1.

## 1.0.0-alpha.1

### Patch Changes

- 5e4013c: First alpha of the v1 revamp. JWT auth for NestJS 11 and 12 on `jose`, with a KeyStore, Ed25519 by default, opt-in ML-DSA-65 and `kid` rotation. Opaque rotating refresh tokens, access-token revocation, and native guards with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. New packages `@mik3dev/auth-password` (argon2id, policy, HIBP) and `@mik3dev/auth-envelope` (AES-KW / X-Wing envelope encryption), plus the `EnvelopeModule` / `PasswordModule` Nest subpaths.
