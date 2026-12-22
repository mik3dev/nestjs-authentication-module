# @mik3dev/nestjs-auth

## 1.0.0-alpha.3

### Patch Changes

- e4fc227: README fixes: the rotation runbook keeps a retiring key for `accessTokenExpiresIn` plus the largest verifier `clockToleranceSec`, every resource server must expect the issuer's `audience`, and the `MemoryKeyStore` example no longer uses a top-level `await` (CJS-safe).
- Updated dependencies [e4fc227]
  - @mik3dev/auth-crypto@1.0.0-alpha.3

## 1.0.0-alpha.2

### Patch Changes

- Updated dependencies [b7c729c]
  - @mik3dev/auth-crypto@1.0.0-alpha.2

## 1.0.0-alpha.1

### Patch Changes

- 5e4013c: First alpha of the v1 revamp. JWT auth for NestJS 11 and 12 on `jose`, with a KeyStore, Ed25519 by default, opt-in ML-DSA-65 and `kid` rotation. Opaque rotating refresh tokens, access-token revocation, and native guards with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. New packages `@mik3dev/auth-password` (argon2id, policy, HIBP) and `@mik3dev/auth-envelope` (AES-KW / X-Wing envelope encryption), plus the `EnvelopeModule` / `PasswordModule` Nest subpaths.
- Updated dependencies [5e4013c]
  - @mik3dev/auth-crypto@1.0.0-alpha.1
