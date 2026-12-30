# Revamp design — `@mik3dev/nestjs-auth`

- **Date:** 2026-12-13
- **Status:** Phases 1-7 implemented, released as `1.0.0-alpha.3`. The text below is the original design; where the code differs, or v1 work is still open, see §12 (reviewed 2026-12-26).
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
- Policy per NIST SP 800-63B: length min 15 by default (8 behind a second factor, see §15), max ≥ 64, no composition rules; optional breached-password check (HIBP k-anonymity, pluggable).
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

- `/.well-known/jwks.json` controller (optional: `jwksRoute: false` removes it; no configurable path, an app that needs one serves `toPublicJwks` from its own controller), publishes active + retiring keys, cache headers.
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
- ~~Redis adapter for refresh/revocation stores in v1 or roadmap~~ Resolved 2026-12-26: neither. The app provides its shared store (§14).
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

1. **Stable `v1.0.0` (phase 7):** open. The version PR check accepts leaving pre mode (#32, done). `scripts/publish.mjs` accepts stable versions. The public API was reviewed (§15). What is left is the release itself (`docs/RELEASING.md` section 7).
2. **Property tests for the password generators (§7):** done (#33). They found that an alphabet whose symbols merge under NFKC gave shorter passwords; such alphabets are now rejected.
3. **Configurable JWKS path (§6.4):** reduced to turning the route off, `jwksRoute: false` (#34). An app that needs another path serves `toPublicJwks` from its own controller.
4. **File / env key adapters (§4.2):** dropped (#35). `importKey` and `keys` take a PEM or JWK string, so `privateKey: process.env.JWT_PRIVATE_KEY` is all an adapter would do.
5. **Redis stores (§11):** not part of the library; the app provides them (§14, #36).
6. **Audit events and rate limiting (§10):** done as designed in §13 (#37): issuer option `onAuthEvent`. Rate limiting stays in the app.
7. **Per-algorithm test vectors (§7):** done (#38). Argon2id, AES-KW and X-Wing have published vectors; the six JWS algorithms have tokens signed with the Go standard library.

## 13. Audit events and rate limiting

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

- The listener runs after the outcome is known and is **not awaited**: only its synchronous part runs inside the call. A throw or a rejection is caught and logged as a throttled warn with no event data; it cannot fail a login.
- `refresh.reused` is emitted even if revoking the family then fails, so a store outage does not hide the detection.
- Best effort: a process that dies right after a login may lose the event. An app that needs a guaranteed trail writes it in its own transaction.
- A plain function, not `@nestjs/event-emitter`: no new dependency. With `registerAsync`, `inject` whatever the listener forwards to.

**Request context (IP, user agent).** No parameter is added. The listener is called in the async context of the request, so an app that uses `AsyncLocalStorage` (or `nestjs-cls`) reads it there.

### 13.3 Why it is not breaking

The option is new and optional, the `subject` field is optional, and no existing signature changes. One rule goes in the docs: new event types may appear in a minor version, so a `switch` over `type` needs a `default`.

### 13.4 Rate limiting

No hook in the core. Login and refresh are the app's routes, so a limiter (`@nestjs/throttler` or a gateway) goes there, and at login it must run **before** `PasswordService.verify`, which is expensive by design. Future packages that own a secret with few digits (`auth-otp`) bring their own attempt limit.

## 14. Shared session stores belong to the app

The library defines the ports (`RefreshTokenStore`, `TokenRevocationStore`), says what each method must guarantee and ships in-memory implementations for development and single-instance services. Where sessions live in production (Redis, Postgres, anything else), the server, the client and its credentials are the app's choice, passed in as `refreshTokenStore` / `revocationStore`.

So no Redis code ships in v1. `examples/auth-server/src/storage` has the reference: working Postgres stores and the contract tests (`store.contract.ts`) that any implementation should pass. If several apps end up writing the same Redis store, it can be added later as an optional subpath without a breaking change.

What a Redis implementation has to get right:

- **Atomic `consume`:** mark the token and read its state in one Lua script. A `GET` followed by a `SET` lets two concurrent calls both succeed.
- **Expiry:** decide against the `now` argument. Use the Redis TTL only to clean up. A used token has to stay until every token of its family has expired, not only itself (#65): on each rotation, extend the TTL of the family's used tokens to the expiry of the new one, plus a few minutes.
- **Revoked families:** keep the revoked mark at least as long as any token of the family, plus a few minutes for a refresh in flight.
- **Cluster:** a script can only touch one hash slot, so its keys need a shared hash tag.
- **Eviction:** use `maxmemory-policy noeviction`. An evicted revocation makes the token valid again.
- **Failover:** replication is asynchronous, so the last writes can be lost: a just-used refresh token could be accepted once more. An app that cannot accept that uses a transactional database.

## 15. API review before 1.0.0 (2026-12-26)

Every export, option, default and type of the four packages was reviewed, because after `1.0.0` changing one needs a major version. Changed:

1. **Unknown options are rejected** by the Nest modules, their `registerAsync` wrappers, `fromCookie`, `issueSession`, `importKey`, `MemoryKeyStore`, `RemoteJwks`, `signJwt` and `verifyJwt`, as auth-password and auth-envelope already did. TypeScript does not report an extra property in what an unannotated `useFactory` returns, so a typo such as `sessionMaxAgee` silently removed the session cap, and `type` instead of `typ` in `verifyJwt` skipped that check. Only plain objects are checked, since a config class can have fields of its own (auth-password and auth-envelope check class instances too).
2. **Password policy minimum: 15** by default, not 8. SP 800-63B-4 made 15 a requirement for a password used as the only factor.
3. **`JwtPayload.sub` and `exp` are required** in the types, as they always were at run time.
4. **`sid`, `client_id` and `cnf` are reserved claims**, so session ids, OAuth clients and key-bound tokens (§10) can use them in a minor version.
5. **Internal names are no longer exported:** the metadata keys and `AuthModuleKind` (nestjs-auth), `DEFAULT_ALGORITHM` and the two RSA sizes (auth-crypto). `public-api.spec.ts` in each package pins the exported values.
6. **What semver covers** is written in the root README ("Versioning").
7. **`verifyJwt` requires `issuer` and `audience`** (added after `1.0.0-alpha.4`, #52): a missing or empty value is a `KeyError`. jose skips a check whose expected value is `undefined`, so an environment variable that was not set accepted a token for any API. An invalid `typ` rule (`null` skipped that check) or `clockToleranceSec` (jose reads the string `'1y'` as a year) is a `KeyError` too. `audience` also takes a list, where one match is enough (#54); the module options still take one audience.
8. **The guards' 401 carries `WWW-Authenticate`** (added after `1.0.0-alpha.4`, #53), as RFC 6750 section 3 requires, over HTTP only: `Bearer realm="api"` without a token and `error="invalid_token"` with a refused one. The realm is a constant because the RFC asks for at least one parameter and an option's value would need escaping and would disclose configuration. The difference tells the client nothing it does not know: whether it sent a token. The JWKS route's 500 is `no-store`.
9. **The policy's lengths can be read** (#55): `DEFAULT_PASSWORD_POLICY` in auth-password and `PasswordService.policy`, so an app does not repeat numbers that a default change would make wrong.
10. **An outage is a 503, not a 401** (#53): while the keys or the revocation list cannot be read, guards still refuse every request, but with a status that does not tell clients to throw the token away. auth-crypto reports it as `KeysUnavailableError`, which is not a `TokenError`. Design: `docs/superpowers/specs/2026-12-27-oauth-sessions-and-503-design.md`.
11. **Sessions for several clients and APIs** (#48, #49, same design): `issueSession` takes `clientId`, `audience` and `loginId`; `issueAccessToken` issues a token without a session; `refreshSession` and `revokeSession` check the client before the token is used up, through a new `find` in `RefreshTokenStore`. The new keys of `SessionData` and of `status: 'reused'` are required, and reserved names in `claims` throw. All of it changes the store contract, so it had to come before `1.0.0`.

Reviewed and kept:

- **`jwksRoute` in the type of the factory's result.** Excluding it would reject every factory annotated as `(): AuthModuleOptions`. It fails at boot with a clear message.
- **`familyId` in the stores and `sessionId` in the events** are the same value. Renaming would change every store implementation; it is documented instead.
- **No default `sessionMaxAge`.** Some apps (mobile) want sessions that last while they are used. The docs recommend setting it.
