# @mik3dev/nestjs-auth

## 1.0.0-alpha.8

### Patch Changes

- 5046f2c: - **Breaking:** the type `CookieExtractor` is not exported any more, and `fromCookie` returns a `TokenExtractor`. The settings it showed are internal. Nothing changes at runtime.
- 5046f2c: - **Breaking:** `verifyJwt` needs `typ`, the kind of token it accepts: `{ values: ['at+jwt'] }` for access tokens, `{ values: ['JWT'] }` for ID tokens, or `'any'` for no check. Before, leaving it out skipped the check, so an ID token passed for an access token when both had the same issuer and audience. TypeScript points at each call, and a call without it throws `KeyError`. The guards of `@mik3dev/nestjs-auth` always checked it.
  - **Breaking:** `KeyStore` has no optional `rotate` any more, since the library never called it. `MemoryKeyStore.rotate()` stays, and a store of your own can keep its method: type the variable as the class, not as `KeyStore`.
  - `assertDistinctKeys` is marked as internal and not covered by semver.
- Updated dependencies [5046f2c]
  - @mik3dev/auth-crypto@1.0.0-alpha.8

## 1.0.0-alpha.7

### Patch Changes

- ea89551: - New `CsrfGuard`: the CSRF origin check of the cookie extractor, for routes that work with a cookie of your own, such as a login form or a console with browser sessions.
  - **Security:** an access token in a cookie on a GraphQL-over-WebSocket request (`graphql-ws`) now always gets the CSRF origin check. The handshake is a `GET`, so mutations passed without it before. List the origin of your front end in `allowedOrigins`.
  - `fromCookie` reads `allowedOrigins` and `csrf` only from the options object itself, never from its prototype.
- ec69ad0: - New export `isPublic(reflector, context)`: tells a global guard of your own (`globalGuard: false`) which routes are open, with the same answer as the library's global guard. It replaces reading `IS_PUBLIC_KEY`, which is no longer exported.
- ea89551: - `StaticKeyStore` and `MemoryKeyStore` can hold one active key per algorithm, for example Ed25519 for access tokens and RS256 for OpenID Connect ID tokens, in one JWKS. `getActiveSigningKey(alg)` returns the key of one algorithm; without an argument it returns the default key, the first active one listed, which signs the access tokens. `MemoryKeyStore.generate` takes a list in `alg` and rotates every algorithm together.
  - **Changed:** two active keys of different algorithms no longer fail boot. When you move to another algorithm, set the old key to `retiring`, or the first one listed keeps signing. With several active keys, the issuer logs at boot which one signs the access tokens.
  - `KeyStore.getActiveSigningKey` has an optional `alg` parameter. A store of your own still compiles and works. Make it reject an algorithm that it does not have.
  - `@mik3dev/nestjs-auth` re-exports `signJwt` and `SignOptions`, for ID tokens.
  - `importKey` and the key stores take a PEM private key as bytes (`Uint8Array`), so a key opened with `auth-envelope` can be zeroed after the import. The type of `KeyInput.privateKey` is now `string | Uint8Array`: code that reads it as a string needs a check.
- Updated dependencies [ea89551]
  - @mik3dev/auth-crypto@1.0.0-alpha.7

## 1.0.0-alpha.6

### Patch Changes

- ec3dd19: - **Security:** a used refresh token that comes back after its own expiry is now treated as reuse, and the session is revoked. Before, it was a plain 401: when a thief had refreshed first and the real app came back late, nobody noticed and the thief kept the session.
  - **Breaking:** a custom `RefreshTokenStore` has to answer `reused` for a used token while any token of its family has not expired, and must prune a family only as a whole. TypeScript does not point at it: run the updated contract tests of the example app, and check by hand any pruning job or per-token TTL (such as a Redis key that expires with its token), which they cannot see. If you copied the Postgres store of the example, update its `find` and `consume` and the pruning statement in `schema.sql`.
  - Used tokens are kept until the session ends, one small record per refresh. Set `sessionMaxAge` to bound it.
  - `revokeSession` with a used and expired token ends the session, instead of doing nothing.
- ad3cc7d: - New hasher option `maxQueue`: the most password hashes that may wait for a slot. One more call to `hash`, `verify` or `verifyDummy` rejects at once with the new `PasswordQueueFullError`, so an app can answer 503 instead of letting every login wait. Without the option nothing changes: the queue has no limit.
  - `@mik3dev/nestjs-auth/password` exports `PasswordQueueFullError` too. When the queue fills up after `verifyAndRehash` has verified the password, the login goes on without a `newHash`.
- @mik3dev/auth-crypto@1.0.0-alpha.6

## 1.0.0-alpha.5

### Patch Changes

- aecd799: - `issueSession` takes `clientId` (claim `client_id`), `audience` (claim `aud`, default the module's) and `loginId` (claim `sid`). They are kept with the session and repeated on every refresh.
  - `refreshSession(token, { clientId })` and `revokeSession(token, { clientId })` check who presents the token. A session issued with a `clientId` needs the same one on every refresh. A mismatch is a 401 that does not use the token up and leaves the session alive.
  - New `issueAccessToken(subject, options?)`: one access token without a session, for `client_credentials` or an app with refresh turned off.
  - `Session` also returns `sessionId`, `jti`, `exp` and `scope`.
  - **Breaking:** a custom `RefreshTokenStore` has to add `find()`, return `clientId` with `status: 'reused'`, and keep the new `clientId`, `audience` and `loginId` of the session. Without `find()` the app does not boot. Upgrade every issuer instance before you use the new options: an older one ignores them on refresh.
  - **Breaking:** a reserved name in `claims` throws instead of being dropped, with the name of the option that sets it.
- e32bc45: - **Breaking:** while the keys or the `revocationStore` cannot be read, the guards answer `503 Service Unavailable` (`WsException('Service Unavailable')` on socket.io) instead of 401. Requests are still refused. Clients take a 401 as a bad token and log the user out, so an outage became a wave of logins.
  - **Breaking:** `verifyJwt` and `RemoteJwks` report keys that cannot be read as the new `KeysUnavailableError`, which is not a `TokenError`. A key store that throws or returns an empty list counts as such. A custom `KeyResolver` has to throw `TokenError` when no key matches; any other error now means that the keys could not be read.
- 70639d4: - The guards' 401 carries `WWW-Authenticate` over HTTP, as RFC 6750 requires: `Bearer realm="api"` when the request brought no token, with `error="invalid_token"` when it was refused. A header that the app has already set is kept.
  - The JWKS route answers a key-store failure with `Cache-Control: no-store`. Before, the 500 was marked as cacheable for 5 minutes.
  - `PasswordService.policy` has the `minLength` and `maxLength` in force, defaults included.
  - Docs: the login example stored the upgraded password hash without checking that the stored one was still the hash it had verified. **If you copied it and your app can change passwords, update it**: a change that landed during a login could be undone, and the old password would work again.
- Updated dependencies [e32bc45]
- Updated dependencies [c3d169b]
  - @mik3dev/auth-crypto@1.0.0-alpha.5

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
