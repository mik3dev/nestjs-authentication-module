# Phase 7b: example apps and end-to-end flows

Status: approved design (2026-12-20). Parent: `docs/specs/2026-12-13-revamp-design.md` §3 (examples), §7 (e2e) and §9 phase 7. Phase 7 is split: 7a Nest modules (done), **7b** example apps + e2e of every flow (this doc), 7c docs + release tooling (Changesets, Trusted Publishing) without publishing.

## 1. Intent

Show `@mik3dev/nestjs-auth` integrated into real NestJS projects with every feature, as the portfolio showcase: someone clones the repo, runs the examples and reads idiomatic code for each flow. The e2e suite proves every flow end to end against those same apps, so the examples can't rot. Publishing to npm stays the very last step, after every flow is verified (user rule).

## 2. Goals / non-goals / anti-goals

Goals:
- Two apps under `examples/` (revamp §3): `auth-server` (issuer) and `resource-api` (resource server validating through the issuer's JWKS).
- Every library feature used at least once, in code a reader would copy (list in §5).
- In-memory by default: `pnpm install && pnpm --filter <app> start` runs with no infrastructure.
- Optional Postgres: setting `DATABASE_URL` switches users, refresh tokens and access-token revocation to Postgres, with a `RefreshTokenStore` whose `consume` is atomic.
- E2e of every flow (§6), run in CI: in memory in the main job, plus one job against a Postgres service.

Non-goals:
- GraphQL (decided by the user: HTTP + socket.io only; GraphQL support stays covered by unit tests).
- A frontend / UI. Clients are supertest, socket.io-client and curl snippets in the READMEs.
- An ORM, Redis, email delivery, password reset, account recovery, TOTP / passkeys.
- Publishing the examples or the packages.

Anti-goals:
- Committed key material, peppers, KEKs, tokens or passwords (dev secrets are generated at first run into a git-ignored file, or come from env).
- Examples that teach an insecure pattern: no hand-rolled crypto, no unthrottled login, no unzeroed secret buffers where the library zeroes them, no request-controlled envelope contexts, no `allowInsecureJwksUrl` outside local dev (it is gated by an explicit dev flag and the README says why).
- Example code that depends on test-only hooks in the library (e.g. the internal `AUTH_CLOCK`).

## 3. Constraints

- Node >= 24.7.0 for the examples (they use `@mik3dev/auth-password` and `@mik3dev/auth-envelope`).
- Nest 12, TypeScript, one module format (the builder picks, consistent with Nest 12 defaults); Nest 11 coverage stays in `tests/compat-*`.
- Workspace: add `examples/*` to `pnpm-workspace.yaml`. Each app depends on `@mik3dev/nestjs-auth`, `@mik3dev/auth-envelope` and `@mik3dev/auth-password` explicitly (`workspace:*`); peers are not hoisted (`hoistPattern`), so nothing works by accident. Libraries are consumed from built `dist` like a real user (not via tsconfig `paths` to source).
- Supply-chain settings in `pnpm-workspace.yaml` stay as they are (`minimumReleaseAge: 10080`, `trustPolicy: no-downgrade`, `blockExoticSubdeps`, `strictDepBuilds`, `autoInstallPeers: false`). New deps are pinned to versions older than 7 days; keep the set small: `@nestjs/throttler`, `class-validator`, `class-transformer`, `pg`, `@nestjs/websockets` + `@nestjs/platform-socket.io`, `socket.io-client` (dev), `supertest` (dev). Anything else needs a reason in the plan.
- The example apps are `private: true` and never published; the root `pnpm test` and the husky hook keep their current scope (the example e2e run through their own script, see §6.3).
- Repo conventions apply: conventional commits, no `--no-verify`, `pnpm audit --prod --audit-level high` stays green.

## 4. Approaches considered

Storage (the decision that shapes the most code):
- **A. Memory only.** Zero setup, but never shows how a persistent store is written, which is what a production reader asks first.
- **B. Postgres (+ Redis) via Docker Compose only.** Convincing, but Docker becomes mandatory to run or test anything.
- **C. Hybrid (chosen by the user).** Memory by default; `DATABASE_URL` switches to Postgres stores. CI runs e2e in memory, plus a Postgres job.

Transport scope:
- **HTTP only**, **HTTP + GraphQL + socket.io**, or **HTTP + socket.io (chosen by the user)**: socket.io covers the ws context (handshake auth, ws CSRF, per-message `@CurrentUser`) at the cost of two deps; GraphQL would add the heaviest deps for support already unit-tested.

App layout: two apps, as revamp §3 prescribes (issuer and resource server are different deployables; the JWKS hop between them is the point of the demo).

## 5. Design

### 5.1 `examples/auth-server` (issuer)

Modules: `EnvelopeModule.registerAsync` (KEK from env / dev file), `PasswordModule.registerAsync` (pepper opened from a sealed value via `inject: [ENVELOPE]`, policy, HIBP opt-in by env, fail-open), `AuthenticationModule.registerAsync` with `keyStore` = the example's own `SealedKeyStore` (§5.1.1; Ed25519 default), `ThrottlerModule`, a users module, a storage module that picks memory or Postgres.

Endpoints (all JSON, `ValidationPipe` with `whitelist` + `forbidNonWhitelisted`, body limits as the nestjs-auth README shows):
- `POST /auth/signup`: `PasswordService.check` (policy; HIBP when enabled), `hash`, create the user. Duplicate email answers the same as success timing-wise is not required, but must not leak more than "cannot sign up".
- `POST /auth/login` (`@Public`, throttled per IP): unknown user → `verifyDummy`; known → `verifyAndRehash`, persist `newHash` when present; `issueSession` with roles / scopes / `amr: ['pwd']`.
- `POST /auth/refresh` (`@Public`): `refreshSession`; reuse revokes the family (shown in e2e).
- `POST /auth/logout`: `revokeSession` + `revokeAccessToken` of the current token (revocation store configured). Revocation scope (my call): in memory each app has its own store, so the revoked access token is checked against auth-server routes only; with `DATABASE_URL` both apps use the shared `PgTokenRevocationStore` and the Postgres e2e also checks resource-api rejects it. The README states that a cluster or a separate resource server needs a shared store.
- `POST /auth/logout-all`: `revokeAllSessions` (also the pattern for "after a role or password change").
- `GET /me`: `@CurrentUser`.
- `GET /admin/...`: `@Roles('admin')`; one `@Scopes` route; one `@RequireAmr` route (a step-up amr the login can't give, so it's a visible 403 in e2e).
- `GET /.well-known/jwks.json`: from the module.
- Cookie variant (my call): `extractors` is module-wide, so the auth-server uses `[fromBearerHeader, fromCookie(...)]` with CSRF and `allowedOrigins`. A cookie login route (e.g. `POST /auth/login?mode=cookie` or `/auth/login-cookie`, builder's pick) sets the access token as an `httpOnly; Secure; SameSite=Strict` cookie (the library only reads cookies; the app writes them). E2e shows the cookie flow, a CSRF rejection (bad / missing Origin) and acceptance. resource-api stays Bearer + socket.io handshake.
- `validateUser`: rejects banned users (a `banned` flag on the user record; an admin endpoint or seed toggles it) so a still-valid token stops working.
- Key rotation: an admin-only `POST /admin/keys/rotate` (`@Roles('admin')`) calls `SealedKeyStore.rotate()`. Clock-driven expiry tests must not need the internal `AUTH_CLOCK`; the builder uses short real TTLs.

#### 5.1.1 `SealedKeyStore` (decided by the user: option b of the builder check)

`MemoryKeyStore` only generates keys and `StaticKeyStore` does not rotate, and `keys` / `keyStore` are mutually exclusive, so the example implements the public `KeyStore` interface (`packages/auth-crypto/src/key-store.ts`) itself, the way a production app would over a KMS or secret manager:
- At boot (in the `registerAsync` factory, `inject: [ENVELOPE]`) it opens sealed PEMs for the `active` key and a pre-published `next` key (contexts `boot:signing-key:<id>`), imports each with `importKey` from `@mik3dev/nestjs-auth` (its re-export, ruling R1; the example has no direct `@mik3dev/auth-crypto` dependency), and keeps only the imported `ManagedKey`s (the opened PEM strings are dropped; Buffers zeroed).
- `getVerificationKeys()` returns active + next + unexpired retiring, cheap and in memory (the interface's contract: no I/O per call).
- `rotate()`: next → active, active → retiring (verify only, privateKey dropped, kept until `retiring` expiry ≥ the max access TTL + clock tolerance), and a new `next` is generated in memory (`generateKeyPairSync('ed25519')` → `importKey`). A restarted process starts again from the sealed pair; the README says production would persist rotated keys sealed (e.g. in Postgres) and is out of scope.
- Unit-tested on its own (states, rotate, retiring expiry, no private key on retiring).
- Rotation interval guidance from the nestjs-auth README applies (≥ 15 min vs client JWKS cache). The e2e does **one** rotation: resource-api fetches the JWKS before it (the `next` key is already published at boot), the issuer rotates, and resource-api accepts both a pre-rotation token (retiring) and a post-rotation token (new active) without refetching.

Dev secrets: on first run without env, a script generates a KEK, two Ed25519 keys (active + next) and a pepper, seals the keys and the pepper, and writes them to a git-ignored `.env.local`-style file (KEK separate from sealed values, documented as dev-only). Production guidance in the README: KEK from a secret manager, sealed values from config.

### 5.2 `examples/resource-api` (resource server)

`AuthenticationClientModule.registerAsync` with `jwksUrl` pointing at the auth-server, `revocationStore` = `PgTokenRevocationStore` only when `DATABASE_URL` is set (`allowInsecureJwksUrl` only under the explicit dev flag), `audience` / `issuer` checks, routes with `@Roles` / `@Scopes` / `@CurrentUser`, and a socket.io gateway: handshake auth via `fromSocketIoHandshake`, a guarded message handler returning the per-message `@CurrentUser`, an unguarded `@Public` one. Nest 12, so the global guard covers message handlers.

### 5.3 Postgres option

- `pg` only, no ORM. Plain SQL schema file(s) applied at boot when `DATABASE_URL` is set (idempotent `CREATE TABLE IF NOT EXISTS`) or by a script; the builder picks one and documents it.
- Tables: users (email unique, PHC hash, roles, banned), refresh tokens (hash PK, family, subject, expiry, consumed marker, session data), revoked families, revoked access-token jtis with expiry.
- `PgRefreshTokenStore` implements the `RefreshTokenStore` contract exactly (`save` / `consume` / `revokeFamily` / `revokeSubject`, semantics in `packages/nestjs-auth/src/sessions/refresh-token-store.ts`): `consume` is atomic per hash in one statement (e.g. `UPDATE ... SET consumed_at = $now WHERE hash = $1 AND consumed_at IS NULL RETURNING ...`, with a reuse / invalid distinction), saving into a revoked family yields an unconsumable token, `revokeSubject` catches in-flight successors. `PgTokenRevocationStore` implements `revoke` / `isRevoked`.
- Contract tests run the same scenarios against the memory store and the Postgres store (concurrent `consume` of one hash: exactly one `ok`).
- `docker-compose.yml` with a Postgres service for local use; credentials are local-dev only and come from env, not from the compose file defaults in a way that looks like a real secret.

### 5.4 Docs

A README per app: what it shows (feature → file map), how to run (memory / Postgres), curl walkthrough of signup → login → me → refresh → logout, the security notes the code relies on (throttling, JWKS cache vs rotation interval, dev-only flags). The root README links to `examples/`.

## 6. End-to-end tests

### 6.1 Flows (each one a test, both apps real, over HTTP / socket.io)

Revamp §7: sign → verify via JWKS (resource-api accepts an auth-server token); key rotation without downtime (rotate while resource-api keeps accepting old and new tokens); refresh rotation + reuse detection (reused token → family revoked → successor rejected); refresh-as-access rejected (opaque refresh token in `Authorization` → 401); alg confusion rejected (a token signed `HS256` with the public key as secret, and `alg: none` → 401).

Plus: signup policy rejection; login wrong password / unknown user (same 401); throttled login (429 after the limit); rehash on login (a user seeded with a weaker hash gets `newHash` persisted); `@Roles` / `@Scopes` / `@RequireAmr` 403; banned user via `validateUser` → 401 with a valid token; logout revokes the access token (401 before `exp`) and the refresh token; logout-all revokes every session; cookie flow + CSRF rejection (bad origin) and acceptance; socket.io handshake without a token connects (the global guard covers message handlers, not `handleConnection`) but guarded messages are refused with `Unauthorized`; with a token → per-message user; the `@Public` handler works either way; expired access token → 401 (short TTL).

### 6.2 Storage matrix

The flows run in memory. The storage-sensitive ones (refresh, reuse, logout, logout-all, revocation, rehash persistence) plus the store contract tests also run with `DATABASE_URL` against Postgres.

### 6.3 Running

- `pnpm test:examples` (root script): builds the libraries, then runs the e2e in memory. Not part of `pnpm test` / the pre-commit hook (too slow, needs a build).
- `pnpm test:examples:pg`: same with `DATABASE_URL` (local Docker or CI service).
- CI: a new job on Node 24.7.0 (the floor) running `test:examples`, and a job with a `postgres` service container running `test:examples:pg`. Workflow permissions stay `contents: read`; the Postgres password is a throwaway CI value.

## 7. Left to the builder

Module format, file layout inside each app, the exact cookie-route wiring, the rotation trigger (admin endpoint vs script), how e2e boot the two apps (in-process `NestFactory` on ephemeral ports is the default expectation), migration-at-boot vs script, and the seed mechanism for the rehash / banned / admin users, all within the constraints above.
