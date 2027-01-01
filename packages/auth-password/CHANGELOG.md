# @mik3dev/auth-password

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

### Patch Changes

- d849bb0: - **Security:** `checkPassword` gives a `breachChecker` of your own the password after NFKC normalization, the form that is hashed. Before, it got the password as typed, so a full-width spelling of a listed password was not found. If you compare with a list of your own, normalize its entries with NFKC too. `hibpBreachChecker` already did this.
  - **Breaking:** `signJwt` throws `KeyError` for `claims` that are not an object, for a `sub` in them that is not a non-empty string or an `nbf` that is not a number, and for an `issuer`, `audience`, `typ` or `jwtId` that is not a non-empty string. `sub`, `nbf`, `typ` and `jwtId` can still be left out. `verifyJwt` already refused most of these tokens. Three values did work and no longer do: a list as `audience`, which the types never allowed (sign one token per API), `typ: null` and `jwtId: ''` (leave them out).
  - **Breaking:** `signJwt` reports every bad `issuedAt` or `expiresIn` as a `KeyError`. Before, some were a plain `Error` or a `TypeError`, and a lifetime too large to be a safe integer was signed.
  - **Breaking:** the `typ` rule of `verifyJwt` is checked in full: an unknown field such as `allowMising`, an `allowMissing` that is not a boolean, and `values` that are empty or have an empty string are a `KeyError`. Before, a mistyped field was ignored.
  - **Breaking:** `importKey` drops the `privateKey` of a key with `status: 'retiring'`, as the key stores already did, and returns a frozen key, `publicJwk` and `warnings` included. A retiring key only verifies: import a key that has to sign as `active`.
  - `refreshSession` throws an error when the store gives back a session with an invalid `subject` or `audience`, before it uses the refresh token up. The usual cause is a store of your own that does not keep `session` whole.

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

No changes in this release.

## 1.0.0-alpha.7

No changes in this release.

## 1.0.0-alpha.6

### Patch Changes

- ad3cc7d: - New hasher option `maxQueue`: the most password hashes that may wait for a slot. One more call to `hash`, `verify` or `verifyDummy` rejects at once with the new `PasswordQueueFullError`, so an app can answer 503 instead of letting every login wait. Without the option nothing changes: the queue has no limit.
  - `@mik3dev/nestjs-auth/password` exports `PasswordQueueFullError` too. When the queue fills up after `verifyAndRehash` has verified the password, the login goes on without a `newHash`.

## 1.0.0-alpha.5

### Patch Changes

- 70639d4: - New export `DEFAULT_PASSWORD_POLICY` (`{ minLength: 15, maxLength: 64 }`), so messages and hints do not have to repeat the numbers.
  - Docs: a passphrase of 7 words or more can be longer than the default `maxLength`; the README example used 8. The login example now stores an upgraded hash only over the one it verified, so it cannot undo a password change made meanwhile.

## 1.0.0-alpha.4

### Patch Changes

- b384896: `generatePassword` now rejects an `alphabet` whose symbols merge or swap under NFKC when they are next to each other, such as a letter plus a combining accent: NFKC changed those passwords, and many ended up shorter than the requested `length`. An `alphabet` now has at most 1024 unique symbols. `generatePassphrase` now rejects a `separator` that is not well-formed, which gave passphrases that could not be hashed. The defaults are not affected.
- 305aa9b: Breaking since `1.0.0-alpha.3`: `checkPassword` asks for at least 15 characters by default, not 8. NIST SP 800-63B-4 requires 15 when the password is the only factor. For logins with a second factor, set `minLength: 8`. Existing hashes keep verifying.

## 1.0.0-alpha.3

No changes in this release.

## 1.0.0-alpha.2

No changes in this release.

## 1.0.0-alpha.1

### Patch Changes

- 5e4013c: First alpha of the v1 revamp. JWT auth for NestJS 11 and 12 on `jose`, with a KeyStore, Ed25519 by default, opt-in ML-DSA-65 and `kid` rotation. Opaque rotating refresh tokens, access-token revocation, and native guards with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. New packages `@mik3dev/auth-password` (argon2id, policy, HIBP) and `@mik3dev/auth-envelope` (AES-KW / X-Wing envelope encryption), plus the `EnvelopeModule` / `PasswordModule` Nest subpaths.
