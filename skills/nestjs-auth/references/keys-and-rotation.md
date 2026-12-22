# Keys and rotation

Covers signing algorithms, `keys` / `StaticKeyStore` / `MemoryKeyStore` / a custom `KeyStore`, `kid`, key states, the rotation runbook and ML-DSA-65.

## 1. Algorithms

| Algorithm | Key | Notes |
|---|---|---|
| `Ed25519` | Ed25519 | Default. Use it unless an interop need says otherwise |
| `ES256`, `ES384` | EC P-256, P-384 | The curve must match the algorithm |
| `RS256`, `PS256` | RSA | < 2048 bits refused; 2048-3071 bits warns at boot; use 3072+. An RSA key without `alg` is `RS256` |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204) | Opt-in post-quantum; Node >= 24.7.0 with OpenSSL >= 3.5 on the issuer and every verifier (section 6) |

There is no `HS*`, `none` or `EdDSA` (use `Ed25519`). Do not add a shared-secret path. A key is only
ever used with the algorithm it was imported for; a token whose header `alg` differs is rejected.

## 2. Providing keys

Pass exactly one of `keys` or `keyStore` to `AuthenticationModule`.

`KeyInput` = `{ privateKey?, publicKey?, alg?, status?, kid? }`. `privateKey` is a PKCS#8 PEM or a JWK
JSON string, `publicKey` an SPKI PEM or JWK JSON string. `alg` is inferred from the key when omitted.
`status` defaults to `'active'`.

- The issuer needs exactly one `active` key with a `privateKey`. `next` and `retiring` keys need only
  a public key. A `retiring` key never keeps its `privateKey`.
- A resource server's `keys` take public keys only.
- PEMs read from env with literal `\n` sequences fail boot: store real newlines (or base64-encode the
  PEM and decode it yourself).
- Never commit, log or print a private key. Generate it with Node and store it in a secret manager,
  or sealed (envelope.md).

```ts
import { AuthenticationModule } from '@mik3dev/nestjs-auth';

// PEMs from a secret manager / env. During a rotation (section 4) the list holds 2 or 3 keys.
export const auth = AuthenticationModule.register({
  keys: [
    { privateKey: process.env.JWT_KEY_CURRENT ?? '', status: 'active' },
    { publicKey: process.env.JWT_KEY_PREVIOUS_PUBLIC ?? '', status: 'retiring' },
  ],
  issuer: 'https://auth.example.com',
  audience: 'example-api',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
});
```

Generate a key pair at runtime (Ed25519 by default) and hand the private part straight to your
secret store; never print it:

```ts
import { generateKeyPairSync } from 'node:crypto';
import { importKey } from '@mik3dev/nestjs-auth';

/** Your secret-manager write. */
declare function storeSecret(name: string, value: string): Promise<void>;

export async function createSigningKey(name: string): Promise<{ kid: string; publicKey: string }> {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  await storeSecret(name, privateKey);
  const { kid } = await importKey({ publicKey }); // the kid and public key are public
  return { kid, publicKey };
}
```

## 3. `kid` and key states

- `kid` is the RFC 7638 SHA-256 thumbprint of the public JWK, unless `KeyInput.kid` is set (wins) or
  the JWK JSON has its own `kid`. It is always in the token header. A private and public JWK with
  different kids fail boot.
- Set `kid` only to match an existing provider kid (resource-server.md). Duplicate kids
  (`duplicate kid: ...`) and one key under two kids (`duplicate key: ...`) fail boot.
- States: `next` (published in the JWKS, does not sign) -> `active` (signs, verifies) -> `retiring`
  (verifies only). The JWKS publishes all three.
- **Removing a key revokes every token it signed.** Keep a `retiring` key until every token signed
  with it has expired: at least `accessTokenExpiresIn` + `clockToleranceSec` after it stopped
  signing. Refresh tokens are opaque and do not depend on signing keys.

## 4. Rotation runbook (`keys` / `StaticKeyStore`)

The rotation interval must exceed the client JWKS cache: a resource server caches the set for up to
10 minutes and the endpoint is cached 5 more (`max-age=300`). So keep at least 15 minutes between
publishing a key and promoting it, and between two rotations.

1. Add the new key with `status: 'next'` (give its `privateKey` too, so step 3 only flips statuses).
   Deploy every issuer instance.
2. Wait at least 15 minutes. Resource servers with local `keys` (no `jwksUrl`) need the new public key
   deployed now, before step 3.
3. Set the new key `active` and the old one `retiring` (public key only). Deploy.
4. After `accessTokenExpiresIn` + `clockToleranceSec` have passed, remove the `retiring` key. Deploy.

Never rotate again within 15 minutes of step 1: a back-to-back rotation promotes a key clients have
not fetched yet, and its tokens fail with 401 until their cache refreshes.

Compromised key: make another key `active` (the `next` key if you have one) and remove the
compromised key at once; every token it signed becomes invalid and those users must log in again.
Resource servers with `jwksUrl` may keep honouring it up to 10 minutes, up to 1 hour if the JWKS
endpoint is unreachable: redeploy them to drop it sooner. Local-`keys` resource servers keep it until
redeployed.

## 5. Key stores

`KeyStore` = `{ getActiveSigningKey(), getVerificationKeys(), rotate?() }`.

- `StaticKeyStore.create(inputs)`: what `keys` uses. Fixed at boot; rotation is the runbook above.
- `MemoryKeyStore.generate({ alg?, gracePeriodMs, now? })`: generates an `active` and a `next` key at
  boot; `rotate()` promotes `next`, retires the old key for `gracePeriodMs` and creates a new `next`.
  Keys are lost on restart (every token dies) and differ per instance (each instance serves its own
  JWKS). Development, tests and single-instance services only. No emergency revoke: restart instead.
- A custom store (KMS, database): `getVerificationKeys()` runs on **every** verified request and every
  JWKS request. Cache it in memory. A throwing store makes the request 401 and logs warn
  `Key resolution failed` (at most once per 30 s). At boot a custom store is checked: unique kids, the
  active key among the verification keys, and the active key has a `privateKey`.

```ts
import { MemoryKeyStore, AuthenticationModule } from '@mik3dev/nestjs-auth';

const keyStore = await MemoryKeyStore.generate({ gracePeriodMs: 20 * 60_000 }); // >= access TTL + tolerance

export const auth = AuthenticationModule.register({
  keyStore,
  issuer: 'https://auth.example.com',
  audience: 'example-api',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
});

// Call from an admin endpoint or a scheduler, never more often than every 15 minutes.
export async function rotateSigningKey(): Promise<string> {
  const active = await keyStore.rotate();
  return active.kid;
}
```

A store that reloads keys from a secret manager and caches them:

```ts
import { StaticKeyStore, type KeyInput, type KeyStore, type ManagedKey } from '@mik3dev/nestjs-auth';

/** Your secret-manager read: the current key list (one active with a privateKey). */
declare function loadKeyInputs(): Promise<KeyInput[]>;

const RELOAD_MS = 60_000;

export class ReloadingKeyStore implements KeyStore {
  private store?: StaticKeyStore;
  private loadedAt = 0;

  private async current(): Promise<StaticKeyStore> {
    const now = Date.now();
    if (this.store && now - this.loadedAt < RELOAD_MS) return this.store;
    this.loadedAt = now; // at most one reload attempt per interval
    try {
      this.store = await StaticKeyStore.create(await loadKeyInputs());
    } catch (error) {
      if (!this.store) throw error; // nothing loaded yet: fail (boot fails, requests get 401)
      // keep the last good set; alert on this in your own logging (never log key material)
    }
    return this.store;
  }

  async getActiveSigningKey(): Promise<ManagedKey> {
    return (await this.current()).getActiveSigningKey();
  }

  async getVerificationKeys(): Promise<ManagedKey[]> {
    return (await this.current()).getVerificationKeys();
  }
}
```

A rotating store whose keys are sealed at rest:
https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/auth-server/src/keys

## 6. ML-DSA-65 (post-quantum)

1. Upgrade the issuer **and every resource server** to Node >= 24.7.0 built with OpenSSL >= 3.5.
   Elsewhere import fails with `ML-DSA-65 requires Node >= 24.7.0`, and a `jwksUrl` client skips the
   key (its tokens get 401) and logs `JWKS refresh failed: ML-DSA-65 key skipped: requires Node >= 24.7.0`.
2. Add the ML-DSA key as `next` with `alg: 'ML-DSA-65'` (or an `AKP` JWK; or
   `MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs })`). Set `alg` explicitly: an ML-DSA
   PEM without it can fail as `privateKey is not a valid PEM or JWK key` on an old Node.
3. Follow the runbook (section 4) to promote it.
4. For the post-quantum guarantee, remove every classical key from the issuer and set
   `algorithms: ['ML-DSA-65']` on the resource servers. Until then a published classical key can be
   forged by a quantum attacker.

- Tokens are about 4.7 KB or more: send them in the `Authorization` header. With a cookie extractor the
  issuer warns at boot (`ML-DSA-65 access tokens are about 4.7 KB or more, above the 4096-byte cookie
  limit; prefer the Authorization header`).
- Clients accept `ML-DSA-65` by default; restrict `algorithms` only to opt out.
- On Node 24.7.x the first ML-DSA sign or verify prints Node's `ExperimentalWarning`.
