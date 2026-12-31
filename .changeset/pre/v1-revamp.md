---
'@mik3dev/auth-crypto': patch
'@mik3dev/auth-envelope': patch
'@mik3dev/auth-password': patch
'@mik3dev/nestjs-auth': patch
---

First stable release. From now on the four packages follow semver: see [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning) for what is stable and what can change.

- `@mik3dev/nestjs-auth`: JWT auth for NestJS 11 and 12. An issuer with opaque, rotating refresh tokens and reuse detection, access-token revocation and a JWKS route; a resource server that validates with local keys or a remote JWKS; native guards, closed by default, with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. `EnvelopeModule` and `PasswordModule` on the `/envelope` and `/password` subpaths.
- `@mik3dev/auth-crypto`: keys and tokens on `jose`, with Ed25519 by default, opt-in ML-DSA-65 and key rotation.
- `@mik3dev/auth-password`: argon2id hashing with optional peppers, a password policy, breach checks and generators.
- `@mik3dev/auth-envelope`: envelope encryption with AES-KW or X-Wing key-encryption keys.

Coming from `1.0.0-alpha.9`: a few checks got stricter. The next entry has them; `@mik3dev/auth-envelope` has none. Coming from an older alpha: the sections below list what changed between alphas as well, with what to do about each breaking change.
