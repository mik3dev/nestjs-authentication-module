# @mik3dev/auth-crypto

## 1.0.0-alpha.8

### Patch Changes

- 5046f2c: - **Breaking:** `verifyJwt` needs `typ`, the kind of token it accepts: `{ values: ['at+jwt'] }` for access tokens, `{ values: ['JWT'] }` for ID tokens, or `'any'` for no check. Before, leaving it out skipped the check, so an ID token passed for an access token when both had the same issuer and audience. TypeScript points at each call, and a call without it throws `KeyError`. The guards of `@mik3dev/nestjs-auth` always checked it.
  - **Breaking:** `KeyStore` has no optional `rotate` any more, since the library never called it. `MemoryKeyStore.rotate()` stays, and a store of your own can keep its method: type the variable as the class, not as `KeyStore`.
  - `assertDistinctKeys` is marked as internal and not covered by semver.

## 1.0.0-alpha.7

### Patch Changes

- ea89551: - `StaticKeyStore` and `MemoryKeyStore` can hold one active key per algorithm, for example Ed25519 for access tokens and RS256 for OpenID Connect ID tokens, in one JWKS. `getActiveSigningKey(alg)` returns the key of one algorithm; without an argument it returns the default key, the first active one listed, which signs the access tokens. `MemoryKeyStore.generate` takes a list in `alg` and rotates every algorithm together.
  - **Changed:** two active keys of different algorithms no longer fail boot. When you move to another algorithm, set the old key to `retiring`, or the first one listed keeps signing. With several active keys, the issuer logs at boot which one signs the access tokens.
  - `KeyStore.getActiveSigningKey` has an optional `alg` parameter. A store of your own still compiles and works. Make it reject an algorithm that it does not have.
  - `@mik3dev/nestjs-auth` re-exports `signJwt` and `SignOptions`, for ID tokens.
  - `importKey` and the key stores take a PEM private key as bytes (`Uint8Array`), so a key opened with `auth-envelope` can be zeroed after the import. The type of `KeyInput.privateKey` is now `string | Uint8Array`: code that reads it as a string needs a check.

## 1.0.0-alpha.6

No changes in this release.

## 1.0.0-alpha.5

### Patch Changes

- e32bc45: - **Breaking:** while the keys or the `revocationStore` cannot be read, the guards answer `503 Service Unavailable` (`WsException('Service Unavailable')` on socket.io) instead of 401. Requests are still refused. Clients take a 401 as a bad token and log the user out, so an outage became a wave of logins.
  - **Breaking:** `verifyJwt` and `RemoteJwks` report keys that cannot be read as the new `KeysUnavailableError`, which is not a `TokenError`. A key store that throws or returns an empty list counts as such. A custom `KeyResolver` has to throw `TokenError` when no key matches; any other error now means that the keys could not be read.
- c3d169b: `verifyJwt` checks the options that decide what it accepts, and throws a `KeyError` when one is wrong. Before, these values, which TypeScript refuses but which can arrive from JavaScript or behind a cast, accepted tokens they should not:

  - `issuer` or `audience` `undefined`, for example an environment variable that is not set: that check was skipped.
  - `typ: null`: that check was skipped.
  - `clockToleranceSec` as a string: `'1y'` accepted tokens that had expired up to a year before.

  The Nest modules were not affected, since they validate their options at boot.

  `audience` also accepts a list, where one match is enough. The type `VerifyOptions['audience']` is now `string | readonly string[]`.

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
