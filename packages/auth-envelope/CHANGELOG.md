# @mik3dev/auth-envelope

## 1.0.0-alpha.8

### Patch Changes

- 5046f2c: - `createEnvelope` accepts `current: false` on a KEK, with the same meaning as leaving it out. Before, it was `invalid envelope options`.

## 1.0.0-alpha.7

No changes in this release.

## 1.0.0-alpha.6

No changes in this release.

## 1.0.0-alpha.5

No changes in this release.

## 1.0.0-alpha.4

No changes in this release.

## 1.0.0-alpha.3

No changes in this release.

## 1.0.0-alpha.2

No changes in this release.

## 1.0.0-alpha.1

### Patch Changes

- 5e4013c: First alpha of the v1 revamp. JWT auth for NestJS 11 and 12 on `jose`, with a KeyStore, Ed25519 by default, opt-in ML-DSA-65 and `kid` rotation. Opaque rotating refresh tokens, access-token revocation, and native guards with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. New packages `@mik3dev/auth-password` (argon2id, policy, HIBP) and `@mik3dev/auth-envelope` (AES-KW / X-Wing envelope encryption), plus the `EnvelopeModule` / `PasswordModule` Nest subpaths.
