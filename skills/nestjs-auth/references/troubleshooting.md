# Troubleshooting

Covers boot errors and warnings with their exact messages and the fix for each.

Search this file for the exact text of the message. `<x>` marks a part filled in at runtime. Never
"fix" an error by weakening a check (turning off the global guard, CSRF, https or the `typ` rule).

## 1. Module options (boot)

Shape errors are thrown as `[AuthenticationModule] Invalid options: <message>` or
`[AuthenticationClientModule] Invalid options: <message>`. They name the option, never its value.

| Message | Cause | Fix |
|---|---|---|
| `options must be an object` | `register()` got no object, or a `registerAsync` factory returned none | Return the options object from the factory |
| `unknown option "<name>"` | Mistyped or invented option, even with value `undefined` (the name is left out when it does not look like one) | Fix the name against the option tables (issuer.md, resource-server.md) |
| `<name> is an AuthenticationClientModule option` / `<name> is an AuthenticationModule option` | Option of the other module | Move it, or remove it |
| `<name> must be returned by useFactory, not set next to it` | Module option placed beside `useFactory` in `registerAsync` | Return it from the factory (only `jwksRoute` goes beside it) |
| `<field> must be a non-empty string` | `issuer` or `audience` missing, empty or whitespace | Set both, on both modules, to the same values |
| `<field> must be a positive whole number of seconds or a timespan string like "15m"` | `accessTokenExpiresIn`, `refreshTokenExpiresIn` or `sessionMaxAge` missing, zero, fractional, or a digit-only string such as `"900"` | Use `900` or `'15m'` |
| `<field> must be a boolean` | `globalGuard`, `jwksRoute`, `allowGenericTyp` or `allowInsecureJwksUrl` is not a boolean (often the env string `"false"`) | Parse env to a real boolean |
| `jwksRoute must be set next to useFactory, not returned by it` | The `registerAsync` factory returned `jwksRoute`; Nest registers controllers before it runs | `registerAsync({ jwksRoute: false, useFactory })` |
| `exactly one of keys or keyStore must be provided` | Issuer got both or neither | Pass one (keys-and-rotation.md) |
| `exactly one of keys or jwksUrl must be provided` | Resource server got both or neither | Pass one (resource-server.md) |
| `keys must be a non-empty array of key objects` | `keys` empty or not objects | Pass `[{ privateKey }]` (issuer) / `[{ publicKey }]` (client) |
| `keys must be public keys only (privateKey is not allowed on a resource server)` | A `privateKey` on `AuthenticationClientModule` | Give it the public key only; never ship the signing key to verifiers |
| `keyStore must expose getActiveSigningKey() and getVerificationKeys()` | Not a `KeyStore` | Implement both methods |
| `refreshTokenStore must expose save(), find(), consume(), revokeFamily() and revokeSubject()` | Incomplete store | Implement the full port (issuer.md section 4) |
| `revocationStore must expose revoke() and isRevoked()` | Incomplete store | Implement both |
| `clockToleranceSec must be a finite number between 0 and 300` | Out of range | Use 0-300; fix the clocks instead of raising it |
| `extractors must be a non-empty array of functions` | Empty, sparse or non-function entries | Pass extractor functions (`fromBearerHeader`, `fromCookie(...)`) |
| `validateUser must be a function` | Wrong type | Pass a function |
| `onAuthEvent must be a function` | Wrong type (such as an event emitter object) | Pass a function that forwards to it |
| `algorithms must be a non-empty subset of Ed25519, ES256, ES384, PS256, RS256, ML-DSA-65` | Unknown algorithm (`HS256`, `EdDSA`, ...) | Use the allow-list; `EdDSA` is `Ed25519` |
| `jwksUrl must be a valid URL` | Unparseable or empty `jwksUrl` | Set the full URL |
| `jwksUrl must use https (set allowInsecureJwksUrl: true only for local http development)` | `http:` (or another scheme) | Use https; `allowInsecureJwksUrl: true` only for local http |
| `allowMissingTokenUse was removed; use allowGenericTyp` | Old option on the client (even `undefined`) | Remove it; use `allowGenericTyp: true` only for third-party tokens |

## 2. Registration and guards (boot)

| Message | Cause | Fix |
|---|---|---|
| `<Module> is registered more than once in this application; register it once (it is global)` | A second `register` / `registerAsync` of `AuthenticationModule`, `AuthenticationClientModule`, `PasswordModule` or `EnvelopeModule` (often in a feature module) | Register once in the root module; feature modules need no import |
| `AuthenticationModule and AuthenticationClientModule both install the global guard; set globalGuard: false on one of them` | Both modules with the default global guard (thrown at `app.init()` / `listen()`) | `globalGuard: false` on one; mark its routes `@UseClientAuth()` / `@UseIssuerAuth()` (routes-and-guards.md section 5) |
| Nest's "can't resolve dependencies" for `JwtAuthGuard` | `JwtAuthGuard` used in an app without `AuthenticationModule` | Use `JwtClientAuthGuard` in a resource server |
| Nest's "can't resolve dependencies" naming `ENVELOPE` or `PasswordService` | `EnvelopeModule` / `PasswordModule` not registered | Register it once in the root module |

## 3. Keys (boot)

`KeyError` messages name the field only and never contain key material.

| Message | Cause | Fix |
|---|---|---|
| `<field> must be a non-empty PEM or JWK JSON string` | Key missing or empty (often an unset env var) | Load the key; fail fast on a missing variable |
| `<field> contains literal "\n" sequences; replace them with real newlines` | PEM from env with escaped newlines | Store real newlines, or base64-encode the PEM and decode it |
| `<field> is not a valid PEM or JWK key` | Corrupt key, wrong format, or an ML-DSA PEM on a Node that cannot parse it | Check the PEM / JWK; for ML-DSA set `alg: 'ML-DSA-65'` to get the real cause |
| `<field> must be a public key; it contains private key material` | A private key passed as `publicKey` | Export the public key (SPKI) |
| `key type or curve is not supported` | Key type outside the allow-list (for example secp256k1, X25519) | Use Ed25519, P-256, P-384, RSA or ML-DSA-65 |
| `alg is not an allowed signing algorithm` | `alg` outside the allow-list | Use an allow-listed `alg` |
| `key does not match alg <alg>` | `alg` set but the key is another type or curve | Fix `alg` or omit it (inferred) |
| `RSA modulus is <n> bits; at least 2048 required` | RSA < 2048 | Generate RSA 3072+ (or switch to Ed25519) |
| `RSA public exponent must be odd and at least 65537` | Weak RSA exponent | Make a new key with 65537 |
| `use of the <field> JWK must be sig` | An encryption key as a signing key | Use a signing key |
| `key_ops of the <field> JWK must include <sign or verify>` | The JWK is for another operation | Use a signing key |
| `alg of the <field> JWK does not match alg <alg>` | The `alg` option and the JWK disagree | Correct the wrong one, or use a signing key |
| `alg of the <field> JWK is not <alg>, the default for this key; set the alg option, or remove alg from the JWK` | No `alg` option and a JWK of another algorithm, usually PS256 | New key: set `alg`. Key that already signs RS256: remove `alg` from the JWK. To move to PS256: clients first, then a new key published as `next` |
| `status must be one of next, active, retiring` | Typo in `status` | Use one of the three |
| `unknown key field "<name>"` | Mistyped field in an entry of `keys` | Only `privateKey`, `publicKey`, `kid`, `alg`, `status` |
| `unknown option "<name>"` | Mistyped option of `MemoryKeyStore.generate`, `RemoteJwks`, `signJwt` or `verifyJwt` | Fix the name |
| `issuer must be a non-empty string` or `audience must be a non-empty string or a non-empty list of them` | `verifyJwt` called with a missing or empty value, often an environment variable that is not set | Set it: nothing was verified |
| `<issuer, audience, typ or jwtId> must be a non-empty string` | `signJwt` called with an empty value or another type. | Set it, or leave `typ` / `jwtId` out |
| `claims must be an object` | `signJwt` called with a list, a string or `null` as claims | Pass an object |
| `sub in claims must be a non-empty string` or `nbf in claims must be a number` | `signJwt` with a claim that `verifyJwt` always refuses, usually a numeric user id | `String(user.id)`; `nbf` in epoch seconds |
| `the refresh token store returned an invalid session` | `refreshSession`: a store of your own lost or changed `session.subject` or `session.audience`. The token is not used up | Store `session` whole, as one JSON value |
| `typ must be a rule with a list of values, or 'any'` | `verifyJwt` called without `typ`, or with one that is not `{ values: [...] }` with at least one value and no empty one | Pass `{ values: ['at+jwt'] }` for access tokens, `{ values: ['JWT'] }` for ID tokens |
| `unknown typ rule field "<name>"` or `allowMissing of the typ rule must be a boolean` | Mistake in the `typ` rule of `verifyJwt` | Only `values` and `allowMissing: true` or `false` |
| `algorithms must be a non-empty list of allowed signing algorithms` | `algorithms` missing, empty or with an unknown value in `verifyJwt` or `RemoteJwks` | List allowed algorithms |
| `options must be an object` or `key fields must be an object` | A list, a string or `null` in place of the options of an auth-crypto call | Pass an object |
| `expiresIn must be a positive number of seconds or timespan` | `signJwt` with a lifetime that is zero, negative or in the past | Use a positive value |
| `clockToleranceSec must be a non-negative number of seconds` | `verifyJwt` called with a string (an environment variable) or a negative number | Convert it to a number |
| `either privateKey or publicKey is required` | Empty `KeyInput` | Give one |
| `privateKey does not match publicKey` | Mismatched pair in one entry | Fix the pair, or pass only `privateKey` |
| `kid of the privateKey JWK does not match kid of the publicKey JWK` | Two JWKs with different `kid` | Make them equal, or set `KeyInput.kid` |
| `kid must be a non-empty string of at most 256 characters` | Bad explicit `kid` | Fix or remove it |
| `duplicate kid: the same key is configured twice` | Two entries share a `kid` | Remove the duplicate |
| `duplicate key: the same key is configured under two kids` | One key listed twice with different kids | Remove one entry |
| `at least one key is required` | `StaticKeyStore.create([])` | Pass keys |
| `at least one active key is required` | No `active` key | Set one `active` |
| `only one active key per algorithm is allowed (<alg>)` | Two `active` keys of one algorithm | Keep one `active`; the other `next` / `retiring` |
| `no active signing key for the requested algorithm` | `getActiveSigningKey(alg)` for an algorithm without an `active` key | Add an `active` key of that algorithm |
| `privateKey given as bytes must be a PEM private key` | Bytes of a JWK or something else, or a buffer zeroed before the import | Pass a JWK as a string; zero only after the store is created (envelope.md) |
| `the active key requires a privateKey to sign` | Active key given as public key only | Give its `privateKey` |
| `keyStore has duplicate verification kids` | Custom store returns a kid twice | Deduplicate |
| `keyStore active key is not among its verification keys` | Custom store's active key not in `getVerificationKeys()` | Include it |
| `keyStore active key requires a privateKey to sign` | Custom store's active key lacks `privateKey` | Return the private key for the active key |
| `gracePeriodMs must be a finite number greater than 0` | `MemoryKeyStore.generate` without a valid grace | Set it >= access TTL + clock tolerance |
| `ML-DSA-65 requires Node >= 24.7.0` | ML-DSA key or generation on a Node / OpenSSL without ML-DSA | Node >= 24.7.0 with OpenSSL >= 3.5, or another algorithm |

## 4. Boot warnings

| Warning | Cause | Fix |
|---|---|---|
| `Using in-memory refresh token store: sessions are not shared across instances and are lost on restart` | No `refreshTokenStore` | Fine for one dev process; production with more than one issuer instance needs a shared store with atomic `consume` |
| `Cookie extractor without allowedOrigins: browsers that do not send Sec-Fetch-Site will be refused` | `fromCookie(name)` with CSRF on and no origins | `fromCookie(name, { allowedOrigins: ['https://app.example.com'] })` |
| `ML-DSA-65 access tokens are about 4.7 KB or more, above the 4096-byte cookie limit; prefer the Authorization header` | ML-DSA key plus a cookie extractor | Send tokens in the `Authorization` header |
| `Key <kid>: RSA modulus is <n> bits; 3072 or more is recommended` | RSA 2048-3071 | Rotate to RSA 3072+ or Ed25519 |
| `NestJS 11 does not run global guards on WebSocket gateways, so these handlers are not authenticated: <gateways>. Add @UseGuards(JwtAuthGuard) (or JwtClientAuthGuard) to each gateway, or mark public handlers @Public()` | Nest 11, global guard on, a gateway handler neither guarded nor `@Public()` | Do what it says (routes-and-guards.md section 8) |
| Same, starting `Could not read the @nestjs/core version; NestJS 11 does not run global guards on WebSocket gateways` | `@nestjs/core/package.json` unreadable (bundler) | Guard the gateways as above; it fails safe |

## 5. Class load (decorators, extractors)

| Message | Cause | Fix |
|---|---|---|
| `@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth` | Both on a method, a class, or across a base class | Remove `@Public()` (the route needs auth) or the requirement |
| `@UseClientAuth() and @UseIssuerAuth() cannot be combined` | Both markers on one route / class chain | Keep one |
| `<decorator> can only decorate methods or classes` | Auth decorator on a getter, setter, property or parameter | Move it to the method or class |
| `<Roles/Scopes/RequireAmr> needs at least one non-empty string` | Decorator with no values, an empty value, or a scope with whitespace | Pass values |
| `@Scopes() can be applied only once to a method or a class: put every value in one @Scopes() (all of them are needed)` (also `@Roles()`, `@RequireAmr()`: `any one of them is enough`) | The same decorator twice, maybe inside `applyDecorators` | One decorator with every value |
| `invalid allowed origin` | `allowedOrigins` entry not a canonical http(s) origin (path, trailing slash, wildcard, default port), or a list with holes or not an array | Use `new URL(o).origin` form, e.g. `https://app.example.com` |
| `unknown cookie option "<name>"` | Mistyped option of `fromCookie` | Only `allowedOrigins` and `csrf` |
| `unknown CSRF option "<name>"` | Mistyped option of `CsrfGuard` | Only `allowedOrigins` |
| `invalid cookie options` / `invalid CSRF options` | Options of `fromCookie` / `CsrfGuard` are not an object, e.g. the array of origins itself | `{ allowedOrigins: [...] }` |
| `invalid cookie name` | Cookie name outside RFC 6265 token chars | Use a plain name such as `__Host-access_token` |

## 6. Runtime errors

| Message | Cause | Fix |
|---|---|---|
| `unknown session option "<name>"` | Mistyped option of `issueSession` (`role` for `roles`), or an object spread into it | Only `amr`, `authTimeSec`, `scope`, `roles`, `clientId`, `audience`, `loginId`, `claims`; anything else goes inside `claims` |
| `session options must be an object` / `client options must be an object` | A list, a string or `null` as the options of `issueSession`, `issueAccessToken`, `refreshSession` or `revokeSession` | Pass an object, such as `{ clientId }` |
| `unknown client option "<name>"` | Mistyped option of `refreshSession` / `revokeSession` | Only `{ clientId }` |
| `invalid clientId`, `invalid audience`, `invalid loginId` | Not a non-empty string (`audience` takes one value, not a list) | Pass a string, or leave the option out |
| `claim "<name>" is reserved` (`: use the <option> option`) | A name that only the service sets is in `claims`, often from spreading a user object | Use the option it names, or pick the fields for `claims` one by one |
| `invalid session subject` | `issueSession` / `revokeAllSessions` with an empty or non-string subject | Pass the user id string |
| `invalid amr` | `amr` missing or empty | `{ amr: ['pwd'] }` |
| `invalid authTimeSec` | Not a non-negative integer (seconds) | Use epoch seconds, or omit |
| `invalid scope` | Empty, or a list item with whitespace | A string, or a list of single scopes |
| `invalid roles` | Not an array of non-empty strings | Fix the list |
| `invalid claims` | Non-JSON value (`Date`, class, `undefined`, `NaN`), depth > 32, or > 4 KiB | Plain JSON values; keep claims small |
| `revocationStore is not configured` | `revokeAccessToken` without `revocationStore` | Configure the store (issuer and resource servers) or drop the call |
| `payload must have jti and exp` | `revokeAccessToken` got an object without `jti` / finite `exp`: not the verified payload, or a `validateUser` result that dropped them | Pass the verified payload; a mapping `validateUser` must return `{ ...payload, ... }` |
| `validateUser must return an object, true, or a falsy value` | `validateUser` returned something else (a number, string, array, `0`, `''`): 500 | Return an object, `true` (keep payload), or `null` / `undefined` / `false` (401) |
| `expiresAt must be a finite number` | `MemoryTokenRevocationStore.revoke` or `MemoryRefreshTokenStore.save` with a bad time | Pass epoch ms |
| `Error generating JWKS: <error>` (error log, 500) | The key store threw, or returned no keys, while serving the JWKS | Fix the key store |

## 7. Runtime warnings

| Warning | Cause | Fix |
|---|---|---|
| `Refresh token reuse detected` | A used refresh token was presented again; its family is revoked | Usually concurrent refreshes: make clients serialize refreshes. On every refresh, or every second one: a store of your own whose `save` or `consume` touches the family's other tokens (issuer.md section 4). Otherwise treat as token theft |
| `Refresh refused: client mismatch` | `refreshSession` was called with a client that is not the one of the session, or without it. 401; the session stays alive | Pass the `clientId` given to `issueSession`. If it already is, someone presents tokens of another client |
| `Auth event listener failed` | `onAuthEvent` threw or rejected; the login or refresh was not affected, that event is lost | Catch and log inside the listener to see the error |
| `Revocation check failed` | `revocationStore.isRevoked` threw, or did not answer `true` or `false`; requests are 503 | Fix the store's availability, and make `isRevoked` return a boolean |
| `Key resolution failed` | The key store threw during verification; requests are 503 | Fix / cache the custom `KeyStore` |
| `JWKS refresh failed: <reason>` | A resource server's JWKS fetch failed (cold start too); cached keys stay in use, else 503 | See reasons below |

`<reason>` is one of: `JWKS request failed` (network, DNS, timeout, TLS, a redirect: redirects are refused),
`JWKS request returned HTTP <status>` (wrong URL or path, global prefix), `JWKS response has no body`,
`JWKS response exceeds the size limit` (> 64 KiB), `JWKS response could not be read`,
`JWKS response is not JSON`, `JWKS response has no keys array`, `JWKS has no usable keys` (keys
without `alg` / `kid`, wrong `use`, outside `algorithms`, or a weak RSA exponent: use local `keys` for
such providers; a weak RSA key is refused there too),
`ML-DSA-65 key skipped: requires Node >= 24.7.0` (upgrade Node).

## 8. Password and envelope errors

| Message | Cause | Fix |
|---|---|---|
| `@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)` | Node too old | Node >= 24.7.0 |
| `@mik3dev/auth-envelope requires Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM)` | Node or its OpenSSL too old | Node >= 24.7.0 built with OpenSSL >= 3.5 |
| `invalid password module options` | Unknown top-level key (only `hasher`, `policy`, `breachCheck`), unknown key next to `useFactory`, or non-boolean `zeroSecrets` | Fix the keys |
| `invalid password hasher options` | Unknown key, out-of-range cost, bad pepper (< 32 bytes, all zero, bad id, no / two `current`), or a pepper zeroed before the hasher copied it | Fix the option; do not `fill(0)` the pepper in the factory |
| `invalid password policy options` | Unknown key, `maxLength` outside 64-1024 or below `minLength` | Fix the policy |
| `invalid breach checker options` | Unknown key, wrong type or `timeoutMs` over 2147483647 in `breachCheck` | Fix the options |
| `invalid password generator options` | Bad `length`, `alphabet`, `words` or `separator`; also an `alphabet` with symbols that NFKC changes, alone or next to each other (combining accents) | Use the documented bounds; use composed letters (`é`), not a letter plus an accent |
| `invalid password service` | `PasswordService` built without the module (listed in a feature module's `providers`) | Remove it from `providers`; inject the one `PasswordModule` provides |
| `password hash queue is full` (`PasswordQueueFullError`) | `hasher.maxQueue` calls already wait: too many logins at once, or the limit is too low | Answer 503 with an interceptor, not 401; check the throttler (passwords.md section 7) |
| `invalid password` | `hash()` of an empty, lone-surrogate or > 1024-byte password | Run `check()` first |
| `breach check failed` | HIBP failure with `failClosed: true` (`breach check failed: <reason>` goes to `onError`), or a `breachChecker` of your own that did not answer `true` or `false` | HIBP: retry later, or accept fail-open. Your own: return a boolean |
| `invalid envelope options` | Bad KEK list (size, id, mode, no / two `current`, all-zero or zeroed key, both `secretKey` and `publicKey`, invalid X-Wing public key), unknown key, or non-boolean `zeroSecrets` | Fix the KEKs; do not `fill(0)` them in the factory |
| `envelope open failed` | Wrong context, tampered or truncated value, unknown / seal-only kid, removed KEK | Check the context string and that the value's KEK is still in `keks` |
| `envelope context must be 1-256 printable ASCII characters` | Bad `seal` context | Use ASCII like `data:users.totp:42` |
| `envelope plaintext must be 1-65536 bytes` | Empty or too large plaintext | Seal secrets only; split or use another tool for bulk data |
| `envelope plaintext must be a well-formed string or a Uint8Array` | Wrong type or lone surrogates | Pass a `Buffer` or valid string |

## 9. Unexpected 401 / 403 / 503 (no message, by design)

401 checklist (over HTTP, `WWW-Authenticate` with `error="invalid_token"` means that a token arrived and
was refused; without it no token was found, so start at 1 and 2):

1. Route should be open? Add `@Public()` (and no per-route guard, which ignores it).
2. Token sent where the extractors look (`Authorization: Bearer <jwt>`, or the cookie / handshake you
   configured)? Explicit `extractors` replace the defaults.
3. `issuer` and `audience` identical on issuer and resource server?
4. Token from another issuer (no `typ: at+jwt`, no `jti`)? `allowGenericTyp: true` on the client.
5. Header `alg` in `algorithms`, `kid` present and published by the issuer (remote JWKS)?
6. Expired, or clocks skewed? `clockToleranceSec` (max 300).
7. Revoked `jti`?
8. `validateUser` returned `null`, `undefined` or `false`? GraphQL without `context: ({ req }) => ({ req })`? A
   subscription? An rpc handler?
9. Refresh: every refresh failure is 401; look for `Refresh token reuse detected`.

403: a `@Roles` / `@Scopes` / `@RequireAmr` requirement failed (claims are frozen at login: re-login
after a role change), or the CSRF check refused a cookie-borne token on an unsafe method or a GraphQL mutation (check
`Origin` against `allowedOrigins`).

503 from a guard: the token was not checked, because the keys or the denylist could not be read. The log
says which: `JWKS refresh failed`, `Key resolution failed` or `Revocation check failed` (section 7). The
token may be good, so a client retries later and does not log the user out. Do not turn it into a 401.
