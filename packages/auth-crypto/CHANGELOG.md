# @mik3dev/auth-crypto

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
