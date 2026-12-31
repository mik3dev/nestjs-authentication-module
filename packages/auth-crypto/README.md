# @mik3dev/auth-crypto

Framework-agnostic JWT key management and signing primitives built on [jose](https://github.com/panva/jose). No Nest dependency. Used by [`@mik3dev/nestjs-auth`](../nestjs-auth).

Alpha. Algorithms (allow-list): `Ed25519` (default), `ES256`, `ES384`, `PS256`, `RS256`, `ML-DSA-65` (post-quantum, Node >= 24.7). `none`, `HS*` and the polymorphic `EdDSA` are never accepted. The one exception is the `alg` of a JWK given to `importKey`: `EdDSA` on an Ed25519 key is read as `Ed25519`.

## Keys

```typescript
import { importKey, StaticKeyStore, MemoryKeyStore } from '@mik3dev/auth-crypto';

const key = await importKey({ privateKey: pem }); // PEM or JWK JSON, or the bytes of a PEM; alg inferred
key.kid; // RFC 7638 SHA-256 thumbprint of the public JWK, always in the JWS header

// A third-party key whose kid is not our thumbprint (for example a provider's JWKS entry):
const provider = await importKey({ publicKey: providerPem, kid: 'provider-kid-1' });

const store = await StaticKeyStore.create([
  { privateKey: current, status: 'active' },
  { publicKey: previous, status: 'retiring' },
  { publicKey: upcoming, status: 'next' },
]);
```

- `kid` precedence: the `kid` option, then a string `kid` in the JWK JSON, then the thumbprint. An empty, non-string or longer than 256 characters `kid` is a `KeyError`.
- Unknown fields and options are refused with a `KeyError` that names them (`unknown key field "statuss"`, `unknown option "algo"`): `importKey`, `StaticKeyStore.create`, `MemoryKeyStore.generate`, `RemoteJwks`, `signJwt` and `verifyJwt`. An instance of a class of yours is not checked for unknown names. A list, a string or `null` in place of the object is a `KeyError` too.
- `privateKey` also takes the bytes of a PEM (`Uint8Array`, `Buffer`). They are read in place, with no string copy (a string cannot be zeroed), and are not changed: call `bytes.fill(0)` once `importKey` or `StaticKeyStore.create` has settled. A JWK has to be a string.
- Key states: `next` (published, does not sign yet), `active` (signs and verifies), `retiring` (verifies only). Removing a key revokes it. `importKey` checks the `privateKey` of a `retiring` key and then drops it. The key it returns is frozen, `publicJwk` and `warnings` included.
- A JWK is only imported for what it says it is for. It is a `KeyError` when `use` is present and not `sig`, when `key_ops` is present without `sign` (`privateKey`) or `verify` (`publicKey`), and when `alg` is present and not the algorithm of the key here (a `null` counts as present). An RSA key is `RS256` unless the `alg` option says otherwise, so a JWK with `"alg": "PS256"` and no `alg` option is refused. Do not change the algorithm of a key that already signs: its `kid` stays the same, and clients that have it cached refuse the new tokens. Allow the new algorithm in the clients and use a new key, published as `next` first.
- RSA keys below 2048 bits, or with a public exponent that is even or below 65537, are refused; 2048 to 3071 bits import with a warning (`key.warnings`). EC curves must match the algorithm. Duplicate kids are an error.
- A store has at least one `active` key and at most one per algorithm. See [Several algorithms](#several-algorithms).
- `MemoryKeyStore.generate({ alg?, gracePeriodMs, now? })` creates an `active` and a `next` key; `rotate()` promotes `next`, retires the old key for `gracePeriodMs` and publishes a fresh `next`. Keys live in memory only: lost on restart, not shared across instances.

### Several algorithms

An OpenID Connect provider usually signs access tokens with Ed25519 and ID tokens with RS256, and publishes both keys in one JWKS:

```typescript
const store = await StaticKeyStore.create([
  { privateKey: ed25519Pem }, // the first active key is the default one
  { privateKey: rsaPem, alg: 'RS256' },
]);

await store.getActiveSigningKey(); // Ed25519
const key = await store.getActiveSigningKey('RS256');
const idToken = await signJwt(key, { sub: 'u1', nonce, token_use: 'id' }, { issuer, audience: clientId, expiresIn: '5m' });
```

- `getActiveSigningKey(alg)` rejects with a `KeyError` when no key of that algorithm is `active`. It never falls back to another one.
- `MemoryKeyStore.generate({ alg: ['Ed25519', 'RS256'], gracePeriodMs })` keeps an `active` and a `next` key for each algorithm. `rotate()` rotates them all and returns the new default key.
- A `KeyStore` of your own that ignores the argument still works for access tokens. Make it reject an algorithm that it does not have.
- Keep the default `typ` (`'JWT'`) on ID tokens. `at+jwt` is what tells an access token apart, so an ID token that carries it could be used as one. `token_use: 'id'` keeps it out of resource servers that accept `JWT` too (`allowGenericTyp` of `@mik3dev/nestjs-auth`).

## Post-quantum signing (ML-DSA-65)

`ML-DSA-65` (FIPS 204) is opt-in: Ed25519 stays the default. Give `importKey` / `StaticKeyStore` an ML-DSA PEM (or an `AKP` JWK) or `alg: 'ML-DSA-65'`, or use `MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs })`. `RemoteJwks` and the `@mik3dev/nestjs-auth` modules default `algorithms` to the whole allow-list, so they accept it unless restricted; `verifyJwt` has no default and requires `algorithms`.

- Needs Node >= 24.7.0 **built with OpenSSL >= 3.5**. Anything else (including a Node linked to an older shared OpenSSL) fails the same capability probe with the same message: `ML-DSA-65 requires Node >= 24.7.0`. The probe checks what jose actually uses (node:crypto keys and their WebCrypto conversion); it runs on first use, never at import.
- On Node < 24.7, an ML-DSA PEM without `alg` fails with a `KeyError`: `privateKey is not a valid PEM or JWK key` (or `publicKey ...`) where OpenSSL cannot parse it, `ML-DSA-65 requires Node >= 24.7.0` where it can (Node 22 builds with OpenSSL 3.5). Pass `alg: 'ML-DSA-65'` to always get the explicit message.
- `RemoteJwks` skips an allowed ML-DSA-65 JWKS key that this Node cannot use (the other keys keep working) and calls `onRefreshError` once per refresh with the fixed `Error('ML-DSA-65 key skipped: requires Node >= 24.7.0')` (no kid, no key data). Keys skipped for other reasons stay silent.
- Tokens are about 4.7 KB or more: send them in the `Authorization` header, not in cookies (4096-byte limit).
- On Node 24.7.x the first ML-DSA sign or verify prints an `ExperimentalWarning`: Node's WebCrypto ML-DSA, which jose uses, is experimental.
- The post-quantum guarantee only holds once no classical key is trusted: remove the classical keys from the issuer and set `algorithms: ['ML-DSA-65']` on verifiers. Until then, tokens under a classical key that is still published can be forged by a quantum attacker.
- A key is only used with the alg it was imported for; an `ML-DSA-65` header against an Ed25519 key (and the reverse) is rejected.

## Signing and verifying

```typescript
import { signJwt, verifyJwt, keyStoreResolver, localKeyResolver, SIGNING_ALGORITHMS } from '@mik3dev/auth-crypto';

const token = await signJwt(await store.getActiveSigningKey(), { sub: 'u1' }, {
  issuer: 'https://auth.example.com',
  audience: 'orders-api',
  expiresIn: '15m',
  typ: 'at+jwt',
});

const claims = await verifyJwt(token, keyStoreResolver(store), {
  issuer: 'https://auth.example.com',
  audience: 'orders-api',
  algorithms: SIGNING_ALGORITHMS,
  typ: { values: ['at+jwt'] },
});
```

`expiresIn` is seconds or a timespan such as `'15m'`. One that gives a token that is already expired (`0`, a negative number, `'-5m'`, `'5m ago'`, `NaN`) is a `KeyError`. So is a timespan that cannot be read (`'15 minuts'`), an `issuer` or `audience` that is not a non-empty string (a list is refused too), `claims` that are not an object, and a `sub` or `nbf` in them that `verifyJwt` always refuses (`sub: 42`: turn a numeric id into a string). `signJwt` also takes `typ` (JOSE header, default `'JWT'`), `jwtId` (sets `jti`) and `issuedAt` (epoch seconds, a non-negative safe integer: sets `iat` and makes `exp` = `issuedAt` + `expiresIn`, so both follow your clock instead of the wall clock at signing; `expiresIn` must then be whole seconds, a positive safe integer, not a timespan string). `verifyJwt` needs a `typ` rule (`{ values, allowMissing? }`), since `typ` is what tells an access token (`at+jwt`) from an ID token (`JWT`) of the same issuer: the header `typ` must match one of `values` (case-insensitive, a leading `application/` is ignored), and a token without `typ` is rejected unless `allowMissing` is true. A mismatch is a `TokenError` with cause `TypMismatch`. `typ: 'any'` skips the check. Leaving `typ` out is a `KeyError`.

```typescript
const at = await signJwt(key, { sub: 'u1' }, { issuer, audience, expiresIn: '15m', typ: 'at+jwt', jwtId: crypto.randomUUID() });
await verifyJwt(at, resolver, { issuer, audience, algorithms: SIGNING_ALGORITHMS, typ: { values: ['at+jwt'] } });
await verifyJwt(idToken, resolver, { issuer, audience: clientId, algorithms: ['RS256'], typ: { values: ['JWT'], allowMissing: true } });
```

`verifyJwt` checks the header algorithm against the allow-list and against the resolved key's own algorithm before verifying the signature. `exp` and `sub` are always required: `exp` must be a finite number and `sub` a non-empty string. An unknown option is a `KeyError`, and so is an `issuer` or `audience` that is missing or empty (a setting that was never defined would otherwise accept a token from any issuer or for any API), an `algorithms` list that is missing, empty or has an unknown algorithm, a `typ` that is missing or not a rule (`values` needs at least one string and no empty one, `allowMissing` is a boolean, and an unknown field is refused), and a `clockToleranceSec` that is not a number of 0 or more (the string `'1y'` would otherwise accept a token that expired months ago). `audience` can be a list, for a route that serves several APIs: one match is enough. Other failures throw `TokenError` with a fixed message and a sanitized cause: claims and token contents never travel in errors. When the keys cannot be read, the token is not checked and the error is `KeysUnavailableError`, which is **not** a `TokenError`: the token may be good, so answer 503 and not 401, and never accept it. Its cause name is `KeyResolutionError` (a key store that throws or returns no keys, or a resolver that throws) or `JwksUnavailable` (a `RemoteJwks` with no usable cached set). A `KeyResolver` of your own only gets a `kid` that is a string or absent; a token with any other `kid` is a `TokenError`. In it, throw `TokenError` when no key matches; any other error counts as keys that could not be read. `KeyStore.getVerificationKeys()` is called on every verification, so keep it cheap and cached.

## Remote JWKS

```typescript
import { RemoteJwks } from '@mik3dev/auth-crypto';

const jwks = new RemoteJwks('https://auth.example.com/.well-known/jwks.json', {
  algorithms: ['Ed25519'],
  onRefreshError: error => logger.warn(error),
});
await verifyJwt(token, jwks.resolver, { issuer, audience, algorithms: ['Ed25519'], typ: { values: ['at+jwt'] } });
```

| Option | Default | Meaning |
|---|---|---|
| `algorithms` | whole allow-list | Algorithms a fetched key and a token header may use |
| `allowInsecureUrl` | `false` | Allow an `http:` URL (local development only). Without it only `https:` is accepted; other schemes are always refused |
| `cooldownMs` | 30 s | Minimum time between two fetches, whatever kids tokens carry |
| `maxAgeMs` | 10 min | Age after which the set is refreshed in the background (known kids never wait) |
| `maxStaleMs` | 1 h | Fail closed: after this long without a successful refresh the set is dropped and tokens are rejected (`KeysUnavailableError`) until a refresh works |
| `timeoutMs` | 5 s | Abort a slower fetch. An integer, at most 2147483647 |
| `maxBytes` | 64 KiB | Reject a larger body |
| `onRefreshError` | none | Called when a fetch fails, also at cold start, at most once per cooldown. The error never contains the URL or response content. Also called once per refresh with `ML-DSA-65 key skipped: requires Node >= 24.7.0` when an allowed ML-DSA-65 key is skipped on a Node without ML-DSA |

Notes:

- The token must carry a `kid`. Keys without `kid`, with `alg` missing or outside `algorithms`, with `use` other than `sig`, with `key_ops` lacking `verify`, with an RSA public exponent that is even or below 65537, with private members, or with a duplicate `kid` are skipped. Some providers (for example Microsoft Entra ID) omit `alg` from their JWKS; use local keys for those.
- Redirects are refused. A response with no usable keys is a failure, never an empty success.
- Rotation interval must exceed the client cache time (10 min cache + any HTTP cache on the endpoint, at least 15 min in total): rotating faster defeats the `next` pre-publication.

## Versioning

See [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning): exported names, options, defaults and types are stable from `1.0.0` on; error texts are not. Rely on `KeyError` / `TokenError` / `KeysUnavailableError`.
