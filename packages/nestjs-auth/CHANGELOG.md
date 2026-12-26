# @mik3dev/nestjs-auth

## 1.0.0-alpha.4

### Patch Changes

- 305aa9b: API review before `1.0.0`. Breaking since `1.0.0-alpha.3`:

  - Unknown options fail boot instead of being ignored, in both modules, next to `useFactory` in every `registerAsync`, and in `fromCookie`. The error names the option. `issueSession` does the same when it is called.
  - `issueSession` drops `sid`, `client_id` and `cnf` from `claims`: they are reserved for later versions.
  - `JwtPayload.sub` and `JwtPayload.exp` are required in the types, as they always were in the tokens. `revokeAccessToken` still takes a partial payload.
  - `IS_PUBLIC_KEY`, `ROLES_KEY`, `SCOPES_KEY`, `AMR_KEY` and the type `AuthModuleKind` are no longer exported.
  - `PasswordModule` asks for passwords of at least 15 characters by default (see `@mik3dev/auth-password`).

- b8f3aca: New issuer option `onAuthEvent`: a listener for `session.issued`, `session.refreshed`, `session.revoked`, `session.all_revoked`, `refresh.reused` and `access_token.revoked`. It is not awaited, cannot fail a login or refresh, and never receives tokens, token hashes or custom claims. `RefreshTokenStore.consume` may return an optional `subject` with `status: 'reused'`, so the event can name the user; existing custom stores keep working.
- aa9cb10: New issuer option `jwksRoute` (default `true`): `false` removes `GET /.well-known/jwks.json`. With `registerAsync`, set it next to `useFactory`. `toPublicJwks` is now exported, so an app can serve the keys from its own controller.
- Updated dependencies [305aa9b]
  - @mik3dev/auth-crypto@1.0.0-alpha.4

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
