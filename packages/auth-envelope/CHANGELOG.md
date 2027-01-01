# @mik3dev/auth-envelope

## 1.0.1

No changes in this release.

## 1.0.0

### Patch Changes

- 5e4013c: First stable release. From now on the four packages follow semver: see [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning) for what is stable and what can change.

  - `@mik3dev/nestjs-auth`: JWT auth for NestJS 11 and 12. An issuer with opaque, rotating refresh tokens and reuse detection, access-token revocation and a JWKS route; a resource server that validates with local keys or a remote JWKS; native guards, closed by default, with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. `EnvelopeModule` and `PasswordModule` on the `/envelope` and `/password` subpaths.
  - `@mik3dev/auth-crypto`: keys and tokens on `jose`, with Ed25519 by default, opt-in ML-DSA-65 and key rotation.
  - `@mik3dev/auth-password`: argon2id hashing with optional peppers, a password policy, breach checks and generators.
  - `@mik3dev/auth-envelope`: envelope encryption with AES-KW or X-Wing key-encryption keys.

  Coming from `1.0.0-alpha.10`: the code is the same, only the version changes. Coming from an older alpha: the sections below list what changed between alphas as well, with what to do about each breaking change.

## 1.0.0-alpha.10

No changes in this release.

## 1.0.0-alpha.9

### Patch Changes

- 0dc34d0: - `refreshSession` with less than 1 s left to the `sessionMaxAge` deadline is still a 401, but no longer uses the token up. Before, a client that retried got a false `refresh.reused` event. This needs a `RefreshTokenStore` whose `find` returns `familyExpiresAt`.
  - `MemoryRefreshTokenStore`: revoking a session that had already expired no longer leaves an entry in memory until the process ends, and revoking many sessions of a subject takes linear time.
  - **Security:** `MemoryRefreshTokenStore.save` throws `expiresAt must be a finite number`. A `NaN`, `Infinity` or missing `expiresAt` was a token that never expired.
  - A refresh token store may return `null` for `claims`, `scope` and `roles` that were not given. Before, `claims: null` failed the refresh after the token was used up, and the other two put `null` in the access token. `familyExpiresAt` is different: leave it out when the session has no `sessionMaxAge`, since `null` is refused.
  - **Security:** `generatePassword()` and `generatePassphrase()` without options ignore a polluted `Object.prototype` (it could shorten the password and its alphabet), and so do a password hasher without peppers, the default `maxConcurrency` and the check of a generator `alphabet`.
  - **Security:** a hole in the `peppers` or `keks` list always fails, also when `Object.prototype` has a value at that index.
  - **Security:** `hibpBreachChecker` treats a 200 response with an empty body as a failure: `onError` and `false`, or a rejection with `failClosed`. Before, it counted as "not breached".
  - **Security:** `checkPassword` rejects with `breach check failed` when a `breachChecker` answers anything but `true` or `false`. Before, `undefined`, `null` or `0` let the password pass. **Breaking:** a checker of your own that returns a count has to return a boolean, for example `count > 0`.
  - **Breaking:** `hibpBreachChecker` rejects a `timeoutMs` over 2147483647 (about 24 days). Node turns a longer one into 1 ms, so every check timed out and, failing open, let any password pass. Use a real timeout, such as the default of 2000.
  - `needsRewrap` is no longer true for a value of a seal-only X-Wing key when `Object.prototype.decap` is polluted.
  - `createEnvelope` throws its constant `invalid envelope options` when a Proxy entry fails while `secretKey` is looked up, instead of the error of the Proxy.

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
