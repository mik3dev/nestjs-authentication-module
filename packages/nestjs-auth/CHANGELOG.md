# @mik3dev/nestjs-auth

## 1.0.1

### Patch Changes

- 7d65562: - `refreshSession` stores the new refresh token before it uses up the old one. Before, it was the other way round: when the store failed in between, the client had no new token, its retry looked like a replay, and the user had to sign in again. Now the retry with the same token works. A used token that comes back still ends the session, and of several refreshes at once still only one succeeds.

  If you have a `RefreshTokenStore` of your own, check that `save` and `consume` leave the other tokens of the family alone: for a moment the old and the new one are both valid. A store with one record per token, like the Postgres one of the example, needs no change. A store that allows only one valid token per session has to change, or its users will be signed out when they refresh: for example one that keeps a single row per session, or whose `consume` retires the other tokens.

  A refresh that fails halfway can leave a record whose token nobody has. It expires like any other. An answer that gets lost after the old token was used up still ends the session.

- @mik3dev/auth-crypto@1.0.1

## 1.0.0

### Patch Changes

- 5e4013c: First stable release. From now on the four packages follow semver: see [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning) for what is stable and what can change.

  - `@mik3dev/nestjs-auth`: JWT auth for NestJS 11 and 12. An issuer with opaque, rotating refresh tokens and reuse detection, access-token revocation and a JWKS route; a resource server that validates with local keys or a remote JWKS; native guards, closed by default, with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. `EnvelopeModule` and `PasswordModule` on the `/envelope` and `/password` subpaths.
  - `@mik3dev/auth-crypto`: keys and tokens on `jose`, with Ed25519 by default, opt-in ML-DSA-65 and key rotation.
  - `@mik3dev/auth-password`: argon2id hashing with optional peppers, a password policy, breach checks and generators.
  - `@mik3dev/auth-envelope`: envelope encryption with AES-KW or X-Wing key-encryption keys.

  Coming from `1.0.0-alpha.10`: the code is the same, only the version changes. Coming from an older alpha: the sections below list what changed between alphas as well, with what to do about each breaking change.

- Updated dependencies [5e4013c]
  - @mik3dev/auth-crypto@1.0.0

## 1.0.0-alpha.10

### Patch Changes

- d849bb0: - **Security:** `checkPassword` gives a `breachChecker` of your own the password after NFKC normalization, the form that is hashed. Before, it got the password as typed, so a full-width spelling of a listed password was not found. If you compare with a list of your own, normalize its entries with NFKC too. `hibpBreachChecker` already did this.
  - **Breaking:** `signJwt` throws `KeyError` for `claims` that are not an object, for a `sub` in them that is not a non-empty string or an `nbf` that is not a number, and for an `issuer`, `audience`, `typ` or `jwtId` that is not a non-empty string. `sub`, `nbf`, `typ` and `jwtId` can still be left out. `verifyJwt` already refused most of these tokens. Three values did work and no longer do: a list as `audience`, which the types never allowed (sign one token per API), `typ: null` and `jwtId: ''` (leave them out).
  - **Breaking:** `signJwt` reports every bad `issuedAt` or `expiresIn` as a `KeyError`. Before, some were a plain `Error` or a `TypeError`, and a lifetime too large to be a safe integer was signed.
  - **Breaking:** the `typ` rule of `verifyJwt` is checked in full: an unknown field such as `allowMising`, an `allowMissing` that is not a boolean, and `values` that are empty or have an empty string are a `KeyError`. Before, a mistyped field was ignored.
  - **Breaking:** `importKey` drops the `privateKey` of a key with `status: 'retiring'`, as the key stores already did, and returns a frozen key, `publicJwk` and `warnings` included. A retiring key only verifies: import a key that has to sign as `active`.
  - `refreshSession` throws an error when the store gives back a session with an invalid `subject` or `audience`, before it uses the refresh token up. The usual cause is a store of your own that does not keep `session` whole.
- Updated dependencies [d849bb0]
  - @mik3dev/auth-crypto@1.0.0-alpha.10

## 1.0.0-alpha.9

### Patch Changes

- 4086903: - **Security:** **Breaking:** `importKey` reads what a JWK says about itself. A JWK with a `use` other than `sig`, with `key_ops` that lack `sign` (private key) or `verify` (public key), or with an `alg` other than the one it is imported for is now a `KeyError`. Before, an encryption key became a signing key without a word. A `null` `use`, `key_ops` or `alg` is refused too. An RSA key is `RS256` by default, so a JWK with `"alg": "PS256"` and no `alg` option signed RS256 until now and is refused from now on. To keep signing RS256, remove `alg` from the JWK. To move to PS256, allow it in the clients first and use a new key, published as `next` before it signs: the same key with another algorithm keeps its `kid`, and clients that have it cached refuse the new tokens. `EdDSA` on an Ed25519 JWK still works, and PEM keys are not affected.
  - **Security:** **Breaking:** an RSA key whose public exponent is even or below 65537 is refused by `importKey` and skipped by `RemoteJwks`. Replace such a key: make a new one with the usual exponent, 65537.
  - **Security:** **Breaking:** `verifyJwt` rejects a token whose `sub` is not a non-empty string. Before, an empty string, `null`, a number, a list or an object passed.
  - **Security:** `verifyJwt` rejects a token whose `exp` is not a finite number. Before, a signed token with `"exp": 1e999` never expired.
  - **Security:** `verifyJwt` rejects a token whose `kid` is not a string before it calls your `KeyResolver`, which now only gets a string or `undefined`.
  - **Security:** `RemoteJwks` no longer keeps an old key set past `maxStaleMs`, or waits longer than one `cooldownMs` for the next fetch, when the system clock is set back.
  - **Security:** `RemoteJwks` and `verifyJwt` copy the lists they check (`algorithms`, `typ.values`), so changing your list later does not change what is accepted.
  - **Breaking:** `verifyJwt` throws a `KeyError` when `algorithms` is missing, empty or has an unknown algorithm, or when `typ.values` has something that is not a string. Before, every token was refused as if the token were bad.
  - **Breaking:** `signJwt` throws a `KeyError` for an `expiresIn` that gives a token that is already expired: `0`, a negative number, `'-5m'`, `'5m ago'`, `NaN`. If a test needs an expired token, set `issuedAt` in the past with a positive `expiresIn`.
  - **Breaking:** `RemoteJwks` refuses a `timeoutMs` that is not an integer or is over 2147483647 (Node turns a longer one into 1 ms, so every fetch timed out), and `algorithms: null` (it allowed every algorithm).
  - **Breaking:** a list, a string or `null` in place of an options object is a `KeyError`. Before, `new RemoteJwks(url, ['Ed25519'])` accepted every algorithm.
  - A token with an unknown `kid` is reported as an outage (`KeysUnavailableError`, 503), not as a bad token, when the key set of `RemoteJwks` gets too old while a refresh fails.
  - A public JWK with the private RSA member `oth` is refused, like the other private members.
- d230740: - **Security:** two `@Scopes`, `@Roles` or `@RequireAmr` of the same kind on one method, or on one class, now throw when the class loads, also through `applyDecorators`. Before, only the upper one counted and the requirement of the other was lost in silence. **Breaking:** put every value in one decorator: `@Scopes('a', 'b')` needs all of them, `@Roles('a', 'b')` and `@RequireAmr('a', 'b')` need any one. A method that overrides its class, and a subclass that overrides its base, work as before.
  - **Security:** over `graphql-ws`, `@CurrentUser()` returns only the user verified for the same operation. Before, a `@Public()` operation still saw the user of an earlier one on the same connection, even after a later operation was refused. This holds for every `context` setup: `req` may be the upgrade request or the connection context that Nest passes by default. `req.user` is still the last verified user of the connection, and is dropped after a refused operation. **Breaking:** a user your app sets on `req` itself (in a connect hook or the context function) is no longer returned there; read `req.user` from the GraphQL context. GraphQL over plain HTTP does not change, as long as `req` is the request. If your `context` builds `req` itself for HTTP, copy `method` too: without it `req` is treated as a `graphql-ws` connection.
  - **Security:** a GraphQL mutation sent as a `GET` now gets the CSRF origin check, for cookie tokens and in `CsrfGuard`. `GET` queries do not change.
  - **Security:** when `isRevoked` of a `TokenRevocationStore` answers anything but `true` or `false`, the request is refused with a 503 and the warning `Revocation check failed` is logged. Before, `undefined`, `null` or `0` let the token in. **Breaking:** a store that returns a count or a row has to return a boolean, for example `count > 0`.
  - **Security:** a token whose `exp` or `iat` is not a finite number is refused (`1e999` in the JSON was read as "never expires").
  - **Breaking:** `fromCookie` and `CsrfGuard` refuse an origin with a `*` (it never matched anything), an `allowedOrigins` that is not a complete array (`null` too: leave it out instead), and options that are not an object, such as `new CsrfGuard(['https://app.example'])`. Write `{ allowedOrigins: ['https://app.example'] }` and list each origin.
  - **Security:** `AuthenticationClientModule` copies `algorithms`, so changing your list later does not change what is accepted. A list with a hole fails boot; before, every token was refused without a word.
  - **Breaking:** `issueSession`, `issueAccessToken`, `refreshSession` and `revokeSession` throw when their options are a list, a string or `null`. Before, they were ignored: `revokeSession(token, 'web')` did not end the session of a token bound to a client. Pass `{ clientId: 'web' }`.
  - A list with a hole in `keys`, `roles` or `amr` is refused with the usual message.
  - The warnings `Key resolution failed`, `Revocation check failed`, `Refresh refused: client mismatch` and `Auth event listener failed` no longer stop for a while when the system clock is set back.
- 01b21f7: - **Security:** with `moduleIdGeneratorAlgorithm: 'deep-hash'`, a second registration of `AuthenticationModule`, `AuthenticationClientModule`, `EnvelopeModule` or `PasswordModule` that looked like the first one was dropped in silence, and only one configuration was used. It now fails boot, as with the default algorithm.
  - **Breaking:** an app that used `deep-hash` and called `register` / `registerAsync` of one of these modules twice now fails to start. Register each module once (they are global), or import the same returned object in both places.
  - **Security:** when the key store returns no verification keys, `/.well-known/jwks.json` answers 500 with `no-store` instead of a cacheable empty set.
  - **Security:** the JWKS route sends `Cache-Control: public, max-age=300` only once it has the keys, so an error or timeout of a global interceptor before that is no longer sent as cacheable. A response that an interceptor answers without running the handler no longer has this header. If an interceptor sets its own `Cache-Control` on this route, set it after `next.handle()`; the route now overwrites one set before.
  - **Breaking:** the JWKS route ignores API versioning: with URI versioning and a `defaultVersion` it stays at `/.well-known/jwks.json` instead of moving to `/v1/.well-known/jwks.json`. Point verifiers at the unversioned path. If your app serves `/.well-known/jwks.json` itself, in any version, set `jwksRoute: false`: the two routes would collide.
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
- Updated dependencies [4086903]
  - @mik3dev/auth-crypto@1.0.0-alpha.9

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
