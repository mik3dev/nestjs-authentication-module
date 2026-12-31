---
"@mik3dev/auth-crypto": patch
"@mik3dev/nestjs-auth": patch
---

- **Security:** **Breaking:** `importKey` reads what a JWK says about itself. A JWK with a `use` other than `sig`, with `key_ops` that lack `sign` (private key) or `verify` (public key), or with an `alg` other than the one it is imported for is now a `KeyError`. Before, an encryption key became a signing key without a word. A `null` `use`, `key_ops` or `alg` is refused too. An RSA key is `RS256` by default, so a JWK with `"alg": "PS256"` and no `alg` option signed RS256 until now and is refused from now on. To keep signing RS256, remove `alg` from the JWK. To move to PS256, allow it in the clients first and use a new key, published as `next` before it signs: the same key with another algorithm keeps its `kid`, and clients that have it cached refuse the new tokens. `EdDSA` on an Ed25519 JWK still works, and PEM keys are not affected.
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
