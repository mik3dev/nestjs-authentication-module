# Phase 7b Example Apps Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two runnable Nest 12 example apps (`examples/auth-server`, `examples/resource-api`) that use every library feature, plus an e2e suite proving every flow, in memory by default and against Postgres when `DATABASE_URL` is set.

**Architecture:** Each app exports a `createApp(config)` factory (tested in-process) and a `main.ts` that listens. `auth-server` composes `EnvelopeModule` → `PasswordModule` + `AuthenticationModule` (custom `SealedKeyStore`) + throttler; `resource-api` uses `AuthenticationClientModule` over the issuer's JWKS plus a socket.io gateway. A storage module picks memory or `pg` stores by config. A third private package `examples/e2e` boots both apps on ephemeral ports and drives them with supertest / socket.io-client.

**Tech Stack:** Nest 12, TypeScript (ESM, `module: nodenext`, compiled with `tsc`), `@nestjs/throttler`, `class-validator`, `class-transformer`, `pg`, `@nestjs/websockets` + `@nestjs/platform-socket.io`, vitest (+ unplugin-swc for decorator unit tests), supertest, socket.io-client.

**Spec:** `docs/superpowers/specs/2026-12-20-phase7b-example-apps-design.md`

## Global Constraints

- Node >= 24.7.0 for every example package (`engines`); CI runs them on 24.7.0.
- Nest 12 only (`^12.0.0`); ESM (`"type": "module"`). Nest 11 stays in `tests/compat-*`.
- `examples/*` added to `pnpm-workspace.yaml` `packages`; every example package is `"private": true`.
- Each app depends explicitly on `@mik3dev/nestjs-auth`, `@mik3dev/auth-envelope`, `@mik3dev/auth-password` as `workspace:*`, consumed from built `dist` (no tsconfig `paths` / vitest alias to library source). `importKey` and the store types come from `@mik3dev/nestjs-auth` (it re-exports them), so no direct `@mik3dev/auth-crypto` dep.
- New third-party deps limited to: `@nestjs/throttler`, `class-validator`, `class-transformer`, `pg` (+ `@types/pg` dev), `@nestjs/websockets`, `@nestjs/platform-socket.io`, `socket.io-client` (dev), `supertest` (+ `@types/supertest`, dev). Versions older than 7 days (`minimumReleaseAge: 10080`). `pnpm-workspace.yaml` security settings unchanged.
- Never commit key material, KEKs, peppers, tokens or passwords. Dev secrets go to a git-ignored `examples/auth-server/.env.local` (mode 0600).
- Envelope contexts: `boot:signing-key:<kid>`, `boot:password-pepper:<id>`. Never request-controlled.
- Issuer `issuer: 'http://localhost:<port>'`-style value from config; `audience: 'example-api'`. Ed25519 keys.
- `allowInsecureJwksUrl` only when config `devInsecureJwks === true` (env `DEV_INSECURE_JWKS=1`); README says why.
- Login: throttled per IP, `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`, JSON body limit `10kb`, password `@MaxLength(1024)`.
- Cookie: name `__Host-access_token`, `httpOnly; Secure; SameSite=Strict; Path=/`; `fromCookie('__Host-access_token', { allowedOrigins: [config.webOrigin] })`.
- Examples must not import library internals or `AUTH_CLOCK`; short real TTLs for expiry tests.
- Root `pnpm test` and the pre-commit hook keep their scope; example tests run via `pnpm test:examples` / `pnpm test:examples:pg`.
- `pnpm lint` and `pnpm typecheck` cover the example packages too (eslint config / tsconfig include them).

## Review Focus

- Two parallel `POST /auth/refresh` with the same token: exactly one 200, the other 401, and the successor of the 200 is then rejected (family revoked); memory and Postgres. (Task 4 memory, Task 7 contract test, Task 8 e2e.)
- Malformed bodies on every endpoint (non-JSON, > 10 kb, extra fields, non-string password, 2000-char password): 400 / 413, never 500, no stack in body. (Task 4.)
- Email normalization: `" A@Example.com "` and `"a@example.com"` are the same user (trim + lowercase) for signup duplicate and login. (Task 3.)
- Restart with an existing `.env.local`: same KEK / sealed keys, a token issued before the restart still validates; the file is created with mode 0600 and is git-ignored. (Task 1, Task 2.)
- resource-api booted while auth-server is unreachable: requests get 401 (not 500, no crash), and succeed once the JWKS is reachable after the cooldown. (Task 6 e2e.)

---

### Task 1: Workspace scaffold and dev secrets

**Files:**
- Modify: `pnpm-workspace.yaml` (add `examples/*`), root `package.json` (scripts `test:examples`, `test:examples:pg`), `.gitignore` (`examples/**/.env.local`), eslint / root tsconfig includes as needed
- Create: `examples/auth-server/{package.json,tsconfig.json,vitest.config.ts}`, `examples/auth-server/src/config.ts`, `examples/auth-server/scripts/dev-secrets.ts`, `examples/auth-server/src/config.spec.ts`
- Create: `examples/resource-api/{package.json,tsconfig.json,vitest.config.ts}`, `examples/resource-api/src/config.ts`
- Create: `examples/e2e/{package.json,tsconfig.json,vitest.config.ts}`

**Interfaces:**
- Produces:
  - `type AuthServerConfig = { port: number; issuer: string; audience: string; webOrigin: string; kek: Uint8Array; kekId: string; sealedSigningKeys: { active: { kid: string; sealed: string }; next: { kid: string; sealed: string } }; sealedPepper: { id: string; sealed: string }; accessTtlSec: number; refreshTtlSec: number; hibp: boolean; databaseUrl?: string; loginLimit: { limit: number; ttlMs: number } }`
  - `loadAuthServerConfig(env: NodeJS.ProcessEnv): AuthServerConfig` (throws `Error('invalid config: <NAME>')`, never echoes values); env names `PORT`, `ISSUER`, `AUDIENCE`, `WEB_ORIGIN`, `KEK` (base64url 32 B), `KEK_ID`, `SIGNING_KEY_ACTIVE_KID`, `SIGNING_KEY_ACTIVE_SEALED`, `SIGNING_KEY_NEXT_KID`, `SIGNING_KEY_NEXT_SEALED`, `PEPPER_ID`, `PEPPER_SEALED`, `ACCESS_TTL_SEC` (default 300), `REFRESH_TTL_SEC` (default 86400), `HIBP` (`1` = on), `DATABASE_URL`, `LOGIN_LIMIT` (default 5), `LOGIN_TTL_MS` (default 60000).
  - `generateDevSecrets(): Promise<Record<string, string>>` (in `scripts/dev-secrets.ts`, uses `@mik3dev/auth-envelope` `generateKek` / `createEnvelope`, `node:crypto` keys + pepper) and a CLI that writes `.env.local` with mode 0600 only if absent.
  - `type ResourceApiConfig = { port: number; issuer: string; audience: string; jwksUrl: string; devInsecureJwks: boolean; databaseUrl?: string }`, `loadResourceApiConfig(env)`; env `PORT`, `ISSUER`, `AUDIENCE`, `JWKS_URL`, `DEV_INSECURE_JWKS`, `DATABASE_URL`.

- [ ] **Step 1: Failing tests** `config.spec.ts`: `loadAuthServerConfig` on `generateDevSecrets()` output parses (kek length 32, defaults 300 / 86400 / 5 / 60000); a missing `KEK` throws `/invalid config: KEK/` and the message contains no env value; `dev-secrets` CLI test (temp dir): creates `.env.local` with mode `0o600`, a second run leaves it byte-identical.
- [ ] **Step 2: Run** `pnpm --filter auth-server exec vitest run config` → FAIL (module not found).
- [ ] **Step 3: Implement** packages, configs, `loadAuthServerConfig`, `loadResourceApiConfig`, `generateDevSecrets` + CLI (`pnpm --filter auth-server dev:secrets`). Pin deps per Global Constraints; `pnpm install` must succeed with the workspace settings.
- [ ] **Step 4: Run** the test → PASS; `pnpm lint && pnpm typecheck` green; `git check-ignore examples/auth-server/.env.local` prints the path.
- [ ] **Step 5: Commit** `chore(examples): scaffold example workspace and dev secrets`.

### Task 2: `SealedKeyStore`

**Files:**
- Create: `examples/auth-server/src/keys/sealed-key-store.ts`, `examples/auth-server/src/keys/sealed-key-store.spec.ts`

**Interfaces:**
- Consumes: `AuthServerConfig.sealedSigningKeys`, `Envelope` (`@mik3dev/auth-envelope` type via `@mik3dev/nestjs-auth/envelope`).
- Produces: `class SealedKeyStore implements KeyStore` with `static async open(envelope: Envelope, sealed: AuthServerConfig['sealedSigningKeys'], options: { retireAfterMs: number; now?: () => number }): Promise<SealedKeyStore>`, `getActiveSigningKey()`, `getVerificationKeys()`, `rotate(): Promise<ManagedKey>`.

- [ ] **Step 1: Failing tests:** opens both sealed PEMs with contexts `boot:signing-key:<kid>` (spy on `envelope.open` args); kids equal the configured kids; `getVerificationKeys()` order active, next; `rotate()` → old next is active, old active is `retiring` with `privateKey === undefined`, a new `next` with a new kid exists; a retiring key disappears from `getVerificationKeys()` once `now() >= retiredAt + retireAfterMs`; wrong context / tampered sealed value rejects with `EnvelopeError` and the message contains no key material; opened Buffers are zeroed (spy).
- [ ] **Step 2: Run** `pnpm --filter auth-server exec vitest run sealed-key-store` → FAIL.
- [ ] **Step 3: Implement.** `importKey({ privateKey: pem, kid, alg: 'Ed25519', status })`; retiring copy via `importKey({ publicKey, kid, status: 'retiring' })`; new next via `generateKeyPairSync('ed25519')`. `retireAfterMs` = `(accessTtlSec + 300) * 1000` at the call site. Rotations are serialized (one in flight).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(examples): SealedKeyStore opens sealed keys and rotates in memory`.

### Task 3: Users and memory storage

**Files:**
- Create: `examples/auth-server/src/users/{user.ts,users.repository.ts,memory-users.repository.ts,users.repository.spec.ts}`, `examples/auth-server/src/storage/storage.module.ts`

**Interfaces:**
- Produces:
  - `type User = { id: string; email: string; passwordHash: string; roles: string[]; scopes: string[]; banned: boolean }`
  - `abstract class UsersRepository { findByEmail(email: string): Promise<User | undefined>; findById(id: string): Promise<User | undefined>; create(input: { email: string; passwordHash: string; roles?: string[]; scopes?: string[] }): Promise<User | 'duplicate'>; updatePasswordHash(id: string, hash: string): Promise<void>; setBanned(id: string, banned: boolean): Promise<void> }` (used as DI token)
  - `normalizeEmail(raw: string): string` (trim + lowercase)
  - `StorageModule.forRoot(config: AuthServerConfig)` → global module providing `UsersRepository`, `REFRESH_TOKEN_STORE`, `REVOCATION_STORE` (Symbol tokens exported from `storage/tokens.ts`): memory implementations now (`MemoryRefreshTokenStore`, `MemoryTokenRevocationStore`); Task 7 adds the `pg` branch.
- [ ] **Step 1: Failing tests:** duplicate email after normalization returns `'duplicate'`; `findByEmail(' A@Example.com ')` finds `a@example.com`; ids are random UUIDs; `updatePasswordHash` / `setBanned` persist; returned users are copies (mutating one doesn't change the store).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(examples): users repository and storage module`.

### Task 4: auth-server sessions (signup, login, refresh, logout, me)

**Files:**
- Create: `examples/auth-server/src/{app.module.ts,create-app.ts,main.ts}`, `src/auth/{auth.controller.ts,dto.ts,auth.service.ts}`, `src/auth/auth.controller.spec.ts`

**Interfaces:**
- Consumes: Tasks 1-3.
- Produces: `createApp(config: AuthServerConfig): Promise<INestApplication>` (Express, `useBodyParser('json', { limit: '10kb' })`, global `ValidationPipe`, not listening); `main.ts` loads env (+ `.env.local` via `process.loadEnvFile` when present) and listens.
- Routes: `POST /auth/signup` `{ email, password }` → 201 `{ id }` | 400 `{ message: 'cannot sign up' }` (policy fail or duplicate, same body); `POST /auth/login` `{ email, password }` → 200 `Session` | 401; `POST /auth/refresh` `{ refreshToken }` → 200 `Session` | 401; `POST /auth/logout` `{ refreshToken }` (Bearer) → 204, revokes session + current access token; `POST /auth/logout-all` (Bearer) → 204; `GET /me` → `{ id, email, roles }`; `GET /.well-known/jwks.json` from the module.
- Module wiring: `EnvelopeModule.registerAsync({ useFactory: () => ({ keks: [{ id: kekId, mode: 'aes-kw', key: kek, current: true }] }) })`; `PasswordModule.registerAsync({ inject: [ENVELOPE], useFactory: opens pepper with `boot:password-pepper:<id>`, `breachCheck: config.hibp ? {} : false` })`; `AuthenticationModule.registerAsync({ inject: [ENVELOPE, REFRESH_TOKEN_STORE, REVOCATION_STORE, UsersRepository], useFactory: keyStore = SealedKeyStore.open(...), accessTokenExpiresIn: accessTtlSec, refreshTokenExpiresIn: refreshTtlSec, validateUser: loads user by `sub`, falsy if missing or banned })`; `ThrottlerModule.forRoot` + `@Throttle({ default: config.loginLimit })` on login.
- Login: unknown user → `passwords.verifyDummy(password)` then 401; known → `verifyAndRehash`; `ok:false` → 401; `newHash` → `updatePasswordHash`; `issueSession(user.id, { amr: ['pwd'], roles, scope: scopes })`.

- [ ] **Step 1: Failing tests** (supertest on `createApp(testConfig)`, secrets from `generateDevSecrets()`): signup 201 then duplicate 400 `cannot sign up`; short password 400 same body; login ok → token works on `/me`; wrong password and unknown email both 401 with identical body; login with a user seeded at a weaker hash (memoryKiB 19456, passes 2 while the app uses passes 3) stores a new hash (repository spy); refresh rotates and the old token then 401; two parallel refreshes with one token → statuses sorted `[200, 401]` and the 200's successor then 401; logout → same access token 401 on `/me` before `exp`, refresh token 401; logout-all → every session's refresh 401; body cases: non-JSON 400, 11 kb 413, extra field 400, number password 400, 2000-char password 400 — none 500, no `stack` in any body; login over the limit → 429; refresh token in `Authorization: Bearer` on `/me` → 401.
- [ ] **Step 2: Run** `pnpm --filter auth-server exec vitest run auth.controller` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(examples): auth-server signup, login, refresh and logout`.

### Task 5: auth-server authorization, cookie flow, ban, rotation

**Files:**
- Create: `examples/auth-server/src/admin/admin.controller.ts`, `src/demo/demo.controller.ts`, `src/auth/cookie.controller.ts`, specs alongside
- Modify: `app.module.ts` (extractors), `auth.controller.ts` only if shared helpers move

**Interfaces:**
- Consumes: Task 4 `createApp`, Task 2 `SealedKeyStore.rotate`.
- Produces routes: `GET /demo/admin` `@Roles('admin')`; `GET /demo/reports` `@Scopes('reports:read')`; `GET /demo/step-up` `@RequireAmr('otp')`; `GET /demo/public` `@Public()`; `POST /admin/keys/rotate` `@Roles('admin')` → 200 `{ active: kid, next: kid }`; `POST /admin/users/:id/ban` `@Roles('admin')` → 204; `POST /auth/login-cookie` → 204 + `Set-Cookie: __Host-access_token=...; HttpOnly; Secure; SameSite=Strict; Path=/` (body never contains the token); extractors `[fromBearerHeader, fromCookie('__Host-access_token', { allowedOrigins: [config.webOrigin] })]`.
- Seeding: `seedAdmin(config, users, passwords)` in `src/users/seed.ts` from env `ADMIN_EMAIL` / `ADMIN_PASSWORD` when both set (none in code).

- [ ] **Step 1: Failing tests:** non-admin 403 on `/demo/admin` and `/admin/keys/rotate`; admin 200; scope missing 403, present 200; `/demo/step-up` 403 for a `pwd` login; `/demo/public` 200 without token; ban → the banned user's still-valid token 401 on `/me`; rotate → JWKS lists new active + next + retiring, a token issued before rotation still 200 on `/me`, a new login's token header `kid` equals the new active kid; cookie login → `/me` with cookie + `Origin: <webOrigin>` 200, with `Origin: https://evil.example` 401, without Origin on POST 401, GET with cookie and no Origin per library rule (assert what the library documents: safe method exempt → 200); cookie value never appears in a response body.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(examples): auth-server roles, scopes, cookie login, ban and key rotation`.

### Task 6: resource-api with socket.io

**Files:**
- Create: `examples/resource-api/src/{app.module.ts,create-app.ts,main.ts}`, `src/notes/notes.controller.ts`, `src/events/events.gateway.ts`, `src/notes/notes.controller.spec.ts`, `src/events/events.gateway.spec.ts`

**Interfaces:**
- Consumes: `ResourceApiConfig`.
- Produces: `createApp(config: ResourceApiConfig, revocationStore?: TokenRevocationStore): Promise<INestApplication>` (socket.io adapter); routes `GET /notes` (any valid token, returns `{ owner: user.sub }`), `GET /notes/admin` `@Roles('admin')`, `GET /notes/reports` `@Scopes('reports:read')`; gateway messages `whoami` (guarded, returns `{ sub }` of the per-message `@CurrentUser`) and `ping` (`@Public`, returns `'pong'`); `AuthenticationClientModule.registerAsync({ jwksUrl, allowInsecureJwksUrl: devInsecureJwks, issuer, audience, revocationStore })`.

- [ ] **Step 1: Failing tests** (issuer stub: an in-test JWKS server signing with a generated Ed25519 key via `importKey` + `signJwt`-equivalent through a tiny local auth-server `createApp` is acceptable; prefer the real auth-server `createApp` from the workspace): valid token 200; wrong audience 401; roles / scopes 403 / 200; socket without token: `whoami` errors with `Unauthorized`, `ping` → `'pong'`; with `auth: { token }` handshake `whoami` → `{ sub }`; resource-api booted against an unreachable `jwksUrl` → 401 (not 500, process alive).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(examples): resource-api with JWKS validation and socket.io gateway`.

### Task 7: Postgres stores

**Files:**
- Create: `examples/auth-server/src/storage/pg/{schema.sql,migrate.ts,pg-users.repository.ts,pg-refresh-token.store.ts,pg-token-revocation.store.ts}`, `examples/auth-server/src/storage/store.contract.ts` (shared scenarios), `*.spec.ts` for memory and pg, `examples/docker-compose.yml`
- Modify: `storage.module.ts` (pg branch when `databaseUrl`), resource-api `create-app` / `main.ts` (shared `PgTokenRevocationStore` when `DATABASE_URL`; the class is exported from a small shared file the resource-api imports from `auth-server`'s package exports `./storage/pg-revocation`, builder may instead duplicate the 30-line class into resource-api — pick one, keep one source of truth preferred)

**Interfaces:**
- Produces: `migrate(pool: Pool): Promise<void>` (idempotent `CREATE TABLE IF NOT EXISTS`, run at boot); `class PgRefreshTokenStore implements RefreshTokenStore` (ctor `(pool: Pool)`); `class PgTokenRevocationStore implements TokenRevocationStore`; `class PgUsersRepository extends UsersRepository`.
- `consume` algorithm (one statement for the atomic step):
  ```sql
  UPDATE refresh_tokens SET consumed_at = $2
   WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > $2
     AND family_id NOT IN (SELECT family_id FROM revoked_families)
  RETURNING family_id, subject, expires_at, family_expires_at, session
  ```
  0 rows → second query by hash: consumed → `{ status: 'reused', familyId }`, else `invalid`. On `ok`, `session` is cleared (slim marker, like the memory store). `save` into a revoked family stores the row but it consumes as `invalid` (the `NOT IN` above). `revokeSubject` inserts every family of the subject into `revoked_families`, so a successor saved later in those families is dead.
- Contract scenarios (run against memory and pg): save → consume ok; second consume reused; 20 concurrent consumes of one hash → exactly one ok; expired → invalid; revokeFamily → consume invalid, and a later save into it consumes invalid; revokeSubject kills existing families, not a later login's family; revocation revoke / isRevoked before and after `expiresAt`.

- [ ] **Step 1: Failing contract tests**; pg suite `describe.skipIf(!process.env.DATABASE_URL)`, fresh schema per run (unique schema name, `search_path`).
- [ ] **Step 2: Run** memory → PASS for memory (contract proves the harness), pg with `docker compose -f examples/docker-compose.yml up -d` + `DATABASE_URL` → FAIL.
- [ ] **Step 3: Implement.** Parameterized queries only.
- [ ] **Step 4: Run** both → PASS.
- [ ] **Step 5: Commit** `feat(examples): Postgres users, refresh-token and revocation stores`.

### Task 8: End-to-end suite, storage matrix and CI

**Files:**
- Create: `examples/e2e/src/{harness.ts,flows.e2e.spec.ts,rotation.e2e.spec.ts,socket.e2e.spec.ts,pg.e2e.spec.ts}`
- Modify: root `package.json` scripts, `.github/workflows/ci.yml` (two jobs)

**Interfaces:**
- Consumes: `createApp` of both apps (workspace deps `auth-server`, `resource-api`, built `dist`).
- Produces: `startStack(opts?: { databaseUrl?: string }): Promise<{ issuerUrl: string; apiUrl: string; stop(): Promise<void> }>` (both apps on port 0, resource-api `jwksUrl` = issuer's, `DEV_INSECURE_JWKS` on, fresh secrets per run).

- [ ] **Step 1: Write e2e** (each a test): sign → verify via JWKS (login on issuer, `GET /notes` on api 200); rotation without downtime (api fetches JWKS first; admin rotates; pre-rotation token and post-rotation token both 200 on api, no extra JWKS fetch needed beyond the first); refresh rotation + reuse (reuse → family revoked → successor 401); refresh-as-access on api 401; alg confusion on api: `HS256` token signed with the public JWK bytes as secret → 401, `alg: none` → 401; expired access token (issuer config `accessTtlSec: 2`, wait > 2 s + skew handling per library tolerance) → 401; banned via `validateUser` on issuer 401; socket.io handshake flows against the api; pg file (`skipIf(!DATABASE_URL)`): refresh / reuse / logout / logout-all / rehash persistence against Postgres, and logout's revoked access token is 401 on **resource-api** too (shared `PgTokenRevocationStore`).
- [ ] **Step 2: Run** `pnpm test:examples` (builds libs + examples, then e2e in memory) → PASS; `docker compose -f examples/docker-compose.yml up -d && DATABASE_URL=... pnpm test:examples:pg` → PASS.
- [ ] **Step 3: CI:** job `examples` (Node 24.7.0, `pnpm install --frozen-lockfile`, `pnpm test:examples`); job `examples-pg` (Node 24.7.0, `services: postgres: image: postgres:17` with throwaway password env, health check, `DATABASE_URL`, `pnpm test:examples:pg`). Workflow `permissions: contents: read` unchanged; no `${{ github.event.* }}` interpolation.
- [ ] **Step 4: Run** the full repo gate (`pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat && pnpm test:scripts`, `check:package` x4, audit) → green.
- [ ] **Step 5: Commit** `test(examples): end-to-end flows in memory and Postgres` and `ci: run example e2e in memory and against Postgres`.

### Task 9: Docs

**Files:**
- Create: `examples/README.md`, `examples/auth-server/README.md`, `examples/resource-api/README.md`
- Modify: root `README.md` (link), `CLAUDE.md` (examples section: layout, commands, the `SealedKeyStore` and pg-store notes, `.env.local`), revamp spec §3 status line if needed

- [ ] **Step 1:** Feature → file map per app; run instructions (memory: `dev:secrets`, `start`; Postgres: compose + `DATABASE_URL`); curl walkthrough signup → login → me → refresh → logout and cookie login with Origin; security notes: throttling + validation + body limit, JWKS cache vs rotation interval (≥ 15 min in production, the e2e does one rotation), `DEV_INSECURE_JWKS` is dev-only, revocation needs a shared store across apps / replicas, rotated keys are in memory only (production persists them sealed), KEK from a secret manager.
- [ ] **Step 2:** Every command in the READMEs run once against a fresh clone state (`dev:secrets`, `start`, the curl lines) → outputs match the README.
- [ ] **Step 3: Commit** `docs(examples): example apps guide`.
