# Revamp design — `@mik3dev/nestjs-auth`

- **Date:** 2026-12-13
- **Status:** Phases 1-7 implemented, released as `1.0.0-alpha.3`. The text below is the original design; where the code differs, or v1 work is still open, see §12 (reviewed 2026-12-26). §13 and §14 are the designs still to be built.
- **Supersedes:** `nestjs-authentication-module@0.1.2-0`

## 1. Goals

Turn the current JWT helper module into a robust, security-first, open-source authentication toolkit for NestJS:

- Token issuance and validation with modern, agile cryptography (Ed25519 default, post-quantum opt-in).
- Pluggable key management with rotation and envelope encryption.
- Password helpers (hashing, policy, generation) — no user management.
- Extensible to other authentication methods (OTP, passkeys, OAuth) without breaking the core.

### Non-goals (v1)

- User storage, ORMs, database schemas, login controllers. The consuming app owns users.
- Session cookies / server-side sessions framework.
- Authorization beyond simple `@Roles()` / `@Scopes()` guards (no policy engine).

## 2. Decisions

| Topic | Decision |
|---|---|
| Repo layout | pnpm monorepo, small opt-in packages |
| Package name | `@mik3dev/nestjs-auth` (+ `@mik3dev/auth-*` framework-agnostic packages) |
| Nest compatibility | peer `^11 \|\| ^12` (Nest 12 is ESM-only) |
| Output | dual ESM + CJS (`tsdown`), `exports` map, `.d.ts` / `.d.cts` |
| Node | dev on 24 LTS (`.nvmrc`); `engines: >=22.12` (require(esm)); CI matrix 22 / 24 / 26 |
| TypeScript | 6.x, `module: nodenext`, strict |
| JOSE library | `jose` 6.x (replaces abandoned `node-jose`) |
| Default signing alg | EdDSA (Ed25519) |
| Package manager | pnpm with supply-chain hardening (see §8) |
| License | MIT |

## 3. Packages

```
packages/
  auth-crypto/     @mik3dev/auth-crypto     no Nest deps
  auth-password/   @mik3dev/auth-password   no Nest deps
  auth-envelope/   @mik3dev/auth-envelope   no Nest deps
  nestjs-auth/     @mik3dev/nestjs-auth     Nest integration (depends on auth-crypto; auth-password and auth-envelope are standalone)
examples/
  auth-server/     Nest app issuing tokens
  resource-api/    Nest app validating via JWKS
```

Framework-agnostic packages keep crypto and password code testable in isolation and reusable outside Nest.

## 4. `@mik3dev/auth-crypto`

### 4.1 Algorithms

Allow-list only; anything else rejected at boot and at verification.

| Tier | Algorithms | Notes |
|---|---|---|
| Default | `EdDSA` (Ed25519) | small tokens, fast, no parameter pitfalls |
| Compatibility | `ES256`, `ES384`, `RS256`/`PS256` | RSA modulus ≥ 3072 enforced; < 2048 refused |
| Post-quantum (opt-in) | `ML-DSA-65` (RFC 9964) | ~3.3 KB signature, ~4.5 KB token; warn on cookie transport |
| Future | PQ/T composite (ML-DSA + Ed25519) | waits for `draft-ietf-jose-pq-composite-sigs` to become RFC |

Never: `none`, `HS*` when asymmetric keys are configured, algorithm taken from token header without allow-list check.

### 4.2 Key store

```ts
interface KeyStore {
  getActiveSigningKey(): Promise<ManagedKey>;
  getVerificationKeys(): Promise<ManagedKey[]>; // next + active + retiring
  rotate(opts?: RotateOptions): Promise<ManagedKey>;
}
```

- Key states: `next` (published, does not sign yet) → `active` (signs + verifies) → `retiring` (verifies only, grace = max token TTL) → `revoked`. Publishing the `next` key before it signs lets resource servers inside their JWKS cooldown accept the first tokens after a rotation.
- Every key has `kid` (RFC 7638 thumbprint) and `alg`; `kid` always in JWS header.
- Adapters v1: file / env (PEM or JWK). Later: AWS KMS, GCP KMS, HashiCorp Vault (separate packages).
- Boot validation: key type matches `alg`, minimum sizes, private/public pair match.

### 4.3 Envelope encryption

For private keys at rest, peppers and other secrets:

- Data encrypted with AES-256-GCM under a random DEK.
- DEK wrapped by a KEK. KEK wrap modes: `aes-kw` (symmetric master key) or **hybrid X25519 + ML-KEM-768** (post-quantum, mitigates harvest-now-decrypt-later).
- Versioned ciphertext format (`v1.<mode>.<kid>.<…>`) so modes can change without migration pain.

### 4.4 Hygiene

- Secrets never logged or included in error messages.
- `crypto.timingSafeEqual` for all secret comparisons.
- Uses native `node:crypto` / WebCrypto where available.

## 5. `@mik3dev/auth-password`

- `hash()` / `verify()` with **Argon2id**. Defaults ≥ OWASP minimum (m=19 MiB, t=2, p=1), configurable. Native `crypto.argon2` only; this package requires Node ≥ 24.7.0 (no `argon2` npm fallback; decided in phase 5).
- `needsRehash(hash)` for transparent parameter upgrades on login.
- Optional **pepper** (HMAC-SHA-256, versioned; secrets passed as a `peppers` option, not the signing `KeyStore`; encrypted at rest once envelope encryption lands).
- `verifyDummy()` — constant-cost path when the user does not exist (anti-enumeration).
- Policy per NIST SP 800-63B: length min 8 (recommend 15), max ≥ 64, no composition rules; optional breached-password check (HIBP k-anonymity, pluggable).
- `generatePassword()` / `generatePassphrase()` using `crypto.randomInt` (no modulo bias).

## 6. `@mik3dev/nestjs-auth`

### 6.1 Modules

- `AuthModule.forRoot / forRootAsync` (issuer). Single options provider; factory runs once.
- `AuthClientModule.forRoot / forRootAsync` (resource server, validates via local keys or remote JWKS).
- Options validated at boot (fail fast).

### 6.2 Tokens

- **Access token:** JWT, header `typ: at+jwt` (RFC 9068), claims `iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`, optional `scope`, `roles`, **`amr`** (RFC 8176), `auth_time`. Short TTL (default 15 min). `clockTolerance` option.
- **Refresh token:** opaque random (256 bit), stored hashed via `RefreshTokenStore` interface. Rotation on every use, **reuse detection** revokes the whole token family. Logout = revoke family.
- Access token rejected if `typ` ≠ `at+jwt` → refresh/access confusion impossible.
- Optional access-token revocation via `jti` deny-list (`TokenRevocationStore`).

### 6.3 Issuance API (extension point)

```ts
authService.issueSession(subject, {
  amr: ['pwd'],          // method(s) used: pwd, otp, hwk, fed, mfa…
  scope, roles, claims,
}): Promise<{ accessToken; refreshToken; expiresIn }>;
```

Every authentication method — password today, OTP/passkey/OAuth later — ends by calling `issueSession`. The core never needs to know how the user proved identity; `amr` records it, enabling step-up checks (`@RequireAmr('mfa')`).

### 6.4 Nest surface

- `/.well-known/jwks.json` controller (optional, configurable path), publishes active + retiring keys, cache headers.
- Guards: global `AuthGuard` + `@Public()`, `@Roles()`, `@Scopes()`, `@RequireAmr()`.
- Extractors: `Authorization: Bearer` (default), cookie (`httpOnly`), custom.
- `@CurrentUser()` works in HTTP, GraphQL, WebSocket and RPC contexts.
- Hook `validateUser(payload)` for app-side checks (banned user, token version).
- Native guards on `jose`; Passport is dropped (decided and done in phase 2), so there is no strategy-name collision and the issuer and client modules coexist in one app.

## 7. Testing & quality

- Unit tests per package, coverage threshold ≥ 80 % enforced.
- E2E with real Nest apps (examples): sign → verify via JWKS, key rotation without downtime, refresh rotation + reuse detection, refresh-as-access rejected, alg-confusion rejected.
- Test vectors for each algorithm; property tests for password generator.

## 8. Supply chain & release

`pnpm-workspace.yaml`:

```yaml
minimumReleaseAge: 10080        # 7 days
trustPolicy: no-downgrade
blockExoticSubdeps: true
strictDepBuilds: true
# explicit allow-list of packages permitted to run install scripts
```

- `packageManager` pinned; CI uses `pnpm/action-setup` (Node 25+ ships no corepack).
- CI on every PR: lint, typecheck, test + coverage, build, `pnpm audit`, CodeQL. Renovate respecting release age.
- Releases: Changesets; publish via npm Trusted Publishing (OIDC) with provenance; no stored npm token.
- Docs: README per package, TypeDoc, `SECURITY.md` (disclosure policy), `CONTRIBUTING.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`.

## 9. Delivery phases (v1)

Each phase = own branch + PR, human-reviewed. No pushes to `main`.

1. **Foundations** — pnpm monorepo, Node 24, TS 6, ESLint 10, tsdown dual build, CI matrix, MIT, rename. Port existing behaviour unchanged.
2. **Crypto core** — `auth-crypto`: `jose`, algorithm allow-list, `KeyStore` + file/env adapter, rotation, JWKS. Remove fallback fake JWK.
3. **Tokens** (done) — `typ` separation, opaque refresh with rotation + reuse detection, revocation, `issueSession` + `amr`. (Boot validation and the single async factory landed earlier.)
4. **Nest DX** — global guard, `@Public`, `@Roles`, `@Scopes`, `@RequireAmr`, cookie extractor, multi-context `@CurrentUser`.
5. **Passwords** — `auth-password` package.
6. **Envelope encryption** — AES-GCM + hybrid ML-KEM KEK wrap; ML-DSA-65 opt-in signing.
7. **Open-source polish** — e2e, examples, docs, Trusted Publishing, `v1.0.0`; `PasswordModule.register/registerAsync` in `nestjs-auth` wrapping `auth-password`.

## 10. Roadmap (post-v1, not implemented yet)

Each lands as its own package built on `issueSession` + `amr`; core stays unchanged.

| Feature | Package (tentative) | `amr` | Notes |
|---|---|---|---|
| TOTP 2FA + recovery codes | `@mik3dev/auth-otp` | `otp`, `mfa` | RFC 6238; secrets encrypted via envelope; recovery codes hashed |
| Email OTP / one-time code | `@mik3dev/auth-otp` | `otp` (`email`) | 6–8 digit code, short TTL, hashed at rest, attempt limit, rate limit per identity + IP; `Mailer` port (app provides transport) |
| Magic link (optional) | `@mik3dev/auth-otp` | `otp` | single-use signed token, same store |
| Passkeys (WebAuthn) | `@mik3dev/auth-passkey` | `hwk`, `user` | registration + authentication ceremonies, `CredentialStore` port, likely built on `@simplewebauthn/server`; discoverable credentials, passwordless and as 2nd factor |
| OAuth 2.0 / OIDC login | `@mik3dev/nestjs-auth-oauth` | `fed` | Google first, then GitHub, Microsoft, Apple, generic OIDC; Authorization Code + PKCE, `state` + `nonce`, ID token validation; likely on `openid-client`; account-linking hook left to app |
| KMS adapters | `@mik3dev/auth-kms-aws`, `-gcp`, `-vault` | — | implement `KeyStore` |
| PQ/T composite signatures | `auth-crypto` | — | once IETF draft is an RFC and `jose` supports it |
| DPoP (sender-constrained tokens) | `nestjs-auth` | — | RFC 9449, optional |

Shared requirements for all methods: audit events through the port in §13 (which also covers rate limiting), no secrets in logs.

## 11. Open questions

- ~~Native guard on `jose` vs keep Passport~~ Resolved in phase 2: native guards, no Passport.
- ~~Redis adapter for refresh/revocation stores in v1 or roadmap~~ Resolved 2026-12-26: in v1, as the `/redis` subpath of `@mik3dev/nestjs-auth` (§14).
- ~~Migration guide from `nestjs-authentication-module@0.x`~~ Resolved: README section "Migrating from `nestjs-authentication-module`".

## 12. Implementation status vs this design (2026-12-26)

### 12.1 Where the code differs

Unless noted otherwise, the code is the current behaviour and this design is out of date on these points.

- **RSA size (§4.1):** keys under 2048 bits are refused and keys of 2048-3071 bits only log a warning. The 3072-bit minimum is not enforced.
- **`nbf` (§6.2):** access tokens carry no `nbf`. It is a reserved claim (`RESERVED_CLAIMS`), so the caller cannot set it and the issuer never does.
- **`@CurrentUser()` in RPC (§6.4):** it returns `undefined` in rpc contexts, and the auth pipeline answers 401 there. Only HTTP, GraphQL and socket.io are supported.
- **Module API (§6.1):** the modules are `AuthenticationModule` / `AuthenticationClientModule`, with `register` / `registerAsync` instead of `AuthModule.forRoot` / `forRootAsync`.
- **JWKS (§6.4):** it publishes `next` + `active` + `retiring` keys (the design text omits `next`).

### 12.2 v1 gaps

Tracking issue: #39.

1. **Stable `v1.0.0` (phase 7):** open. The version PR check accepts leaving pre mode (#32, done). Still needed: the `pre.json` / alpha-line guards in `scripts/publish.mjs` (see `docs/RELEASING.md`) and the public API frozen.
2. **Property tests for the password generators (§7):** open (#33).
3. **Configurable JWKS path (§6.4):** reduced to turning the route off, `jwksRoute: false` (#34). An app that needs another path serves `toPublicJwks` from its own controller.
4. **File / env key adapters (§4.2):** dropped (#35). `importKey` and `keys` take a PEM or JWK string, so `privateKey: process.env.JWT_PRIVATE_KEY` is all an adapter would do.
5. **Redis stores (§11):** in v1, designed in §14 (#36).
6. **Audit events and rate limiting (§10):** designed in §13 (#37). Nothing there changes `issueSession` / `refreshSession`, so it can land before or after the freeze.
7. **Per-algorithm test vectors (§7):** open (#38). Argon2id, AES-KW and X-Wing have fixed vectors; the six JWS algorithms only have round trips.

## 13. Audit events and rate limiting (design)

### 13.1 What the library reports

The app calls the library from its own controllers, so it already sees every login attempt and every 401. It cannot see two things: that a refresh failed because of **token reuse** (the 401 is the same on purpose), and the id that links a login to its later refreshes. One optional issuer option covers both:

```ts
onAuthEvent?: (event: AuthEvent) => void | Promise<void>;

/** `at` is epoch ms. `sessionId` is the refresh family id: it identifies a session and grants nothing. */
type AuthEvent =
  | { type: 'session.issued'; at: number; sessionId: string; subject: string; amr: string[] }
  | { type: 'session.refreshed'; at: number; sessionId: string; subject: string }
  | { type: 'session.revoked'; at: number; sessionId: string; subject?: string }
  | { type: 'session.all_revoked'; at: number; subject: string }
  | { type: 'refresh.reused'; at: number; sessionId: string; subject?: string }
  | { type: 'access_token.revoked'; at: number; jti: string; subject?: string };
```

- **Never in an event:** tokens, token hashes, custom claims, keys.
- **Not reported:** failed logins (the app does the login), guard 401 / 403 and malformed refresh tokens (unbounded volume, and the app sees them).
- `ConsumeResult` with `status: 'reused'` gains an optional `subject`, filled by the bundled stores. It is optional because existing custom stores do not return it.

### 13.2 Delivery

- The listener runs after the outcome is known and is **not awaited**: it cannot delay a login. A throw or a rejection is caught and logged as a throttled warn with no event data; it cannot fail a login.
- `refresh.reused` is emitted even if revoking the family then fails, so a store outage does not hide the detection.
- Best effort: a process that dies right after a login may lose the event. An app that needs a guaranteed trail writes it in its own transaction.
- A plain function, not `@nestjs/event-emitter`: no new dependency. With `registerAsync`, `inject` whatever the listener forwards to.

**Request context (IP, user agent).** No parameter is added. The listener is called in the async context of the request, so an app that uses `AsyncLocalStorage` (or `nestjs-cls`) reads it there.

### 13.3 Why it is not breaking

The option is new and optional, the `subject` field is optional, and no existing signature changes. One rule goes in the docs: new event types may appear in a minor version, so a `switch` over `type` needs a `default`.

### 13.4 Rate limiting

No hook in the core. Login and refresh are the app's routes, so a limiter (`@nestjs/throttler` or a gateway) goes there, and at login it must run **before** `PasswordService.verify`, which is expensive by design. Future packages that own a secret with few digits (`auth-otp`) bring their own attempt limit.

## 14. Redis stores (design)

### 14.1 Shape

A subpath, `@mik3dev/nestjs-auth/redis`, not a fifth npm package: it needs no dependency of its own, and a new package would mean a manual first publish and another trusted publisher.

```ts
import { RedisRefreshTokenStore, RedisTokenRevocationStore, type RedisEval } from '@mik3dev/nestjs-auth/redis';

type RedisEval = (script: string, keys: string[], args: string[]) => Promise<unknown>;

const run: RedisEval = (script, keys, args) => redis.eval(script, keys.length, ...keys, ...args); // ioredis
const run: RedisEval = (script, keys, args) => client.eval(script, { keys, arguments: args });    // node-redis

refreshTokenStore: new RedisRefreshTokenStore(run),
revocationStore: new RedisTokenRevocationStore(run),
```

The app owns the client (URL, TLS, credentials, retries, shutdown). Both stores take `{ prefix }`, default `{mik3dev-auth}:`.

### 14.2 Data

| Key | Holds | Lives until |
|---|---|---|
| `t:<token hash>` | family, subject, expiries, session JSON; the session is dropped on consume | expiry, or 5 min after its last use if later |
| `f:<family id>` | revoked flag, latest expiry | the longest-lived token of the family, plus the same 5 min |
| `s:<subject>` | sorted set of family ids by expiry | its longest-lived family |
| `j:<jti>` | expiry of a revoked access token | that expiry |

- Every operation that decides something is one Lua script, which Redis runs atomically. `consume` first reads the token's family (it never changes) and then runs a script on the declared `t:` and `f:` keys, so exactly one of many concurrent calls gets `ok`.
- Expiry is decided against the `now` the service passes, as in the other stores. The Redis TTL only cleans up, with a 5 min margin for clock differences.
- **Fails closed:** a token whose `f:` key is missing is `invalid`, so losing that key ends the session instead of forgetting that it was revoked.
- The session JSON is stored and returned as an opaque string. Only token hashes are stored, never tokens.

### 14.3 Limits to document

- **Cluster:** a script can only touch one hash slot, so the default prefix has a hash tag and all auth keys live on one shard. A custom `prefix` needs its own tag there.
- **Eviction:** use `maxmemory-policy noeviction`. An evicted `j:` key makes a revoked access token valid again until it expires.
- **Failover:** replication is asynchronous, so a failover can lose the last writes: a just-consumed refresh token could be accepted once more, or a just-made revocation be lost. An app that cannot accept that uses a store on a transactional database (the Postgres stores in `examples/auth-server`).
- **Outage:** same as any store. A refresh gets the store's error (not a 401), and a configured revocation check answers 401.

### 14.4 Tests

- The store contract in `examples/auth-server/src/storage/store.contract.ts` (already run against memory and Postgres) moves to a shared place and runs against a real Redis, with both `ioredis` and `node-redis`.
- Extra cases: 20 concurrent consumes from separate connections, a missing `f:` key, TTLs set on every key, a cluster-mode run with the default prefix.
- CI gets a digest-pinned Redis service, like the Postgres one. Without `REDIS_URL` the suite is skipped locally, never in CI.
