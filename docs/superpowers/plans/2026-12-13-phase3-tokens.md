# Phase 3 — Tokens Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `at+jwt` access tokens, opaque rotating refresh tokens with reuse detection, optional `jti` revocation, and `issueSession` / `refreshSession` / `revokeSession` / `revokeAllSessions` / `revokeAccessToken` on `AuthenticationService`.

**Architecture:**
- auth-crypto gains a `typ` header on signing and a `typ` rule on verification. Nothing else in auth-crypto changes.
- nestjs-auth gains `sessions/`, which holds the two store ports, their memory implementations, a duration helper and the session logic used by `AuthenticationService`.
- `token_use`, `signAccessToken`, `signRefreshToken` and `JwtRefreshGuard` are removed.

**Tech Stack:** TypeScript 6, NestJS 11/12, jose 6 (auth-crypto only), `node:crypto` (randomBytes, createHash, randomUUID), Vitest, supertest.

**Spec:** `docs/superpowers/specs/2026-12-13-phase3-tokens-design.md` (parent: `docs/specs/2026-12-13-revamp-design.md`). Read both, plus the repo `CLAUDE.md`.

## Global Constraints

- Node `>=22.12.0` runtime, dev on 24 (`source ~/.nvm/nvm.sh && nvm use 24`). Nest peer `^11.0.0 || ^12.0.0`.
- No new runtime dependencies. jose stays auth-crypto's only runtime dependency. Random bytes, hashing and UUIDs come from `node:crypto`.
- Coverage ≥ 80% on every metric, per package.
- Never log, return, or put in an error message: token values, token hashes, claims, `jti`s, subjects, or key material.
- Every refresh failure (unknown, expired, reused, revoked, malformed) is `UnauthorizedException('Unauthorized')`. Guards keep their single `UnauthorizedException('Unauthorized')`.
- Programmer errors (bad `issueSession` input, `revokeAccessToken` without a store) throw a plain `Error` with a fixed message that never echoes values.
- Commits use conventional commits and end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. The husky pre-commit hook (lint + typecheck + test) must pass. Never use `--no-verify`.
- TS: a type used in a decorated constructor signature is imported with `import type` (TS1272).
- Every task leaves `pnpm lint && pnpm typecheck && pnpm test` green.

## Review Focus

1. **Garbage refresh input** to `refreshSession` / `revokeSession`: a number, `undefined`, a 10 MB string, a JWT, a 43-character string with `=` or `.`. Expected: 401 (`refreshSession`) or a silent no-op (`revokeSession`), with no store call. The test is in Task 4.
2. **Logout racing an in-flight refresh:** `revokeFamily` runs between `consume` and `save` of the successor. Expected: the successor is unusable afterwards. The test is in Task 2 (`save` into a revoked family) and in Task 4.
3. **Store outage during refresh** (`consume` or `getActiveSigningKey` throws). Expected: the error propagates unchanged (5xx, the token is not burned on a key outage). It is never a 401 that would log the user out, and the message is not rewritten. The test is in Task 4.
4. **`typ` spelling variants:** `application/at+jwt` and `AT+JWT` are accepted, `at+jwt ` (trailing space) and `jwt` (strict mode) are rejected. The test is in Task 1.
5. **Prototype-polluting caller claims:** `claims` containing `__proto__`, `amr`, `jti`, `token_use` or `scope` must neither override the reserved claims nor pollute objects. Expected: reserved names are stripped, and `__proto__` is dropped. The test is in Task 4.

## Planning rulings

1. **`now` parameter on both ports.** `isRevoked(jti, now)` and `revoke(jti, expiresAt)` take epoch ms, like `consume(hash, now)`. The memory stores have no clock of their own. Why: one time source, the service's. The spec's sketch had `isRevoked(jti)`.
2. **Relaxed claims under `allowGenericTyp`.** The client guard in `allowGenericTyp` mode applies the relaxed claim rules to every token, including `at+jwt` ones: `sub` + `exp` required; `iat` and `jti` type-checked only when present. The spec said `at+jwt` tokens keep the strict rules there. Why: `verifyJwt` returns only the payload. The deviation is harmless because the signature already binds the token to the trusted issuer. Cost if wrong: a signed `at+jwt` token from that issuer without `jti` is accepted in generic mode.
3. **Store errors propagate.** Errors thrown by `RefreshTokenStore` propagate out of `refreshSession` (Review Focus 3). Why: a 401 on a DB outage would force every client to log out. The spec lists only token failures as 401.
4. **Reuse warning.** A detected reuse logs a warn with the exact message `Refresh token reuse detected` (no ids). Why: it is a security signal the operator needs, and the message is fixed.
5. **Internal clock token.** The service clock is the DI token `AUTH_CLOCK` (`() => number`, ms), provided as `Date.now` and not exported from `index.ts`. Tests override it.
6. **Interim refresh `typ` in Task 3.** Task 3 temporarily signs refresh JWTs with header `typ: refresh+jwt`. Task 4 deletes them. Why: every commit stays green.

## File map

| File | Change |
|---|---|
| `packages/auth-crypto/src/jwt.ts` | `SignOptions.typ` / `jwtId`; `VerifyOptions.typ: TypRule` |
| `packages/auth-crypto/src/index.ts` | export `TypRule` |
| `packages/nestjs-auth/src/sessions/duration.ts` | `TIMESPAN`, `toSeconds()` (moved from `options.validation.ts`) |
| `packages/nestjs-auth/src/sessions/refresh-token-store.ts` | port types + `MemoryRefreshTokenStore` |
| `packages/nestjs-auth/src/sessions/token-revocation-store.ts` | port + `MemoryTokenRevocationStore` |
| `packages/nestjs-auth/src/sessions/session.ts` | `Session`, `IssueSessionOptions`, input validation, reserved claims |
| `packages/nestjs-auth/src/verification/claims.ts` | `ClaimRule = 'strict' \| 'generic'`; no `token_use` |
| `packages/nestjs-auth/src/verification/token-verifier.ts` | `typ` + optional revocation check |
| `packages/nestjs-auth/src/authentication.service.ts` | the session API |
| `packages/nestjs-auth/src/authentication.module.ts`, `authentication-client.module.ts`, `options.validation.ts`, `interfaces.ts`, `tokens.ts`, `index.ts`, `guards/*` | wiring; remove the refresh guard |
| `packages/nestjs-auth/src/__fixtures__/tokens.ts` | default header `typ: 'at+jwt'`; `claims()` adds `jti` |
| `tests/fixtures/app.cjs`, `tests/fixtures/cases.cjs` | move to the session API |
| READMEs, `CLAUDE.md` | Task 6 |

---

### Task 1: auth-crypto `typ` on sign and verify

**Files:**
- Modify: `packages/auth-crypto/src/jwt.ts`, `packages/auth-crypto/src/index.ts`
- Test: `packages/auth-crypto/src/jwt.spec.ts`

**Interfaces:**
- Produces:
  ```ts
  interface SignOptions { issuer; audience; expiresIn; typ?: string /* default 'JWT' */; jwtId?: string }
  interface TypRule { values: readonly string[]; allowMissing?: boolean /* default false */ }
  interface VerifyOptions { issuer; audience; algorithms; clockToleranceSec?; typ?: TypRule /* undefined = no check */ }
  ```
  `TypRule` is exported from the package index. A `typ` mismatch throws `TokenError` with sanitized cause `{ name: 'TypMismatch' }`.

- [ ] **Step 1: Write the failing tests** in `jwt.spec.ts`:
  - `signJwt: typ and jwtId options set the header typ and the jti claim`: with `{ typ: 'at+jwt', jwtId: 'id-1' }`, the decoded header `typ === 'at+jwt'` and the payload `jti === 'id-1'`. The existing default test still expects `typ: 'JWT'` and no `jti`.
  - `verifyJwt: typ rule accepts listed values case-insensitively and with application/ prefix`: tokens with header typ `at+jwt`, `AT+JWT` and `application/at+jwt` pass `{ values: ['at+jwt'] }`.
  - `verifyJwt: typ rule rejects other values, padding and a missing typ unless allowMissing`: header typ `JWT`, `at+jwt ` and an absent `typ` each reject with `TokenError` whose `cause` deep-equals `{ name: 'TypMismatch' }`. An absent `typ` passes `{ values: ['at+jwt'], allowMissing: true }`.
  - `verifyJwt: typ is checked only after the signature`: a token with a bad signature and the wrong typ rejects with a cause whose `name` is not `TypMismatch`.
  - `verifyJwt: no typ option means no typ check`: header typ `whatever` passes.
  Build the crafted-header tokens with jose `SignJWT().setProtectedHeader({...})` in the spec. jose is a dependency here.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/auth-crypto && npx vitest run jwt`
  Expected: the new tests FAIL. The `typ`/`jwtId` options are ignored, and no `TypMismatch` is thrown.

- [ ] **Step 3: Implement it in `jwt.ts`.**
  - `signJwt` uses `options.typ ?? 'JWT'` in the protected header and `setJti(options.jwtId)` when it is given.
  - `verifyJwt` reads `protectedHeader` from `jwtVerify` and, when `options.typ` is set, normalizes the header value. Normalizing means: a non-string or absent value counts as missing; otherwise lowercase it and strip one leading `application/`. It then compares the result against the equally normalized `values`.
  - Throw `new TokenError({ cause: { name: 'TypMismatch' } })` inside the existing `try`, so it goes through the same sanitize path. Make sure the cause survives as `{ name: 'TypMismatch' }`.
  - Export `TypRule` from `index.ts`.

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `cd packages/auth-crypto && npx vitest run && cd ../.. && pnpm typecheck`
  Expected: all PASS. Coverage of `jwt.ts` stays ≥ 80%.

- [ ] **Step 5: Commit**
  `git commit -m "feat(auth-crypto): typ header on sign, typ rule on verify"`

---

### Task 2: Session stores and duration helper

**Files:**
- Create: `packages/nestjs-auth/src/sessions/duration.ts`, `sessions/refresh-token-store.ts`, `sessions/token-revocation-store.ts`, `sessions/stores.spec.ts`, `sessions/duration.spec.ts`
- Modify: `packages/nestjs-auth/src/options.validation.ts` (import `TIMESPAN` from `sessions/duration.ts` instead of defining it)

**Interfaces:**
- Produces (all times are epoch **ms** unless named `*Sec`):
  ```ts
  // duration.ts
  export const TIMESPAN: RegExp;                    // moved verbatim from options.validation.ts
  export function toSeconds(value: ExpiresIn): number; // whole seconds; jose units: s=1 m=60 h=3600 d=86400 w=604800 y=31557600; fractional results floor; throws Error('invalid duration') otherwise

  // refresh-token-store.ts
  export interface SessionData { subject: string; amr: string[]; authTimeSec: number; scope?: string; roles?: string[]; claims: Record<string, unknown> }
  export interface RefreshTokenRecord { tokenHash: string; familyId: string; expiresAt: number; session: SessionData }
  export type ConsumeResult =
    | { status: 'ok'; record: RefreshTokenRecord }
    | { status: 'reused'; familyId: string }
    | { status: 'invalid' };
  export interface RefreshTokenStore {
    save(record: RefreshTokenRecord): Promise<void>;
    consume(tokenHash: string, now: number): Promise<ConsumeResult>; // MUST be atomic per tokenHash
    revokeFamily(familyId: string): Promise<void>;
    revokeSubject(subject: string): Promise<void>;
  }
  export class MemoryRefreshTokenStore implements RefreshTokenStore {}

  // token-revocation-store.ts
  export interface TokenRevocationStore {
    revoke(jti: string, expiresAt: number): Promise<void>;
    isRevoked(jti: string, now: number): Promise<boolean>;
  }
  export class MemoryTokenRevocationStore implements TokenRevocationStore {}
  ```
  The interfaces carry TSDoc that states the atomicity contract, the units, and that `revokeSubject` revokes the families that exist at call time.

- [ ] **Step 1: Write the failing tests**
  - `duration.spec.ts`:
    - `toSeconds(900) === 900`
    - `toSeconds('15m') === 900`
    - `toSeconds('7d') === 604800`
    - `toSeconds('1y') === 31557600`
    - `toSeconds('1.5h') === 5400`
    - `toSeconds('nope')`, `toSeconds(0)` and `toSeconds(-1)` throw.
  - `stores.spec.ts`, `MemoryRefreshTokenStore`:
    - `consume returns ok once, then reused with the familyId`
    - `concurrent consume of one hash: exactly one ok, the rest reused`: `Promise.all` of 5 calls; count the statuses.
    - `consume of an unknown hash is invalid`
    - `consume at or after expiresAt is invalid`: `now === expiresAt` gives invalid.
    - `revokeFamily makes every token of the family invalid, including consumed ones`
    - `save into a revoked family yields a token that consumes as invalid` (Review Focus 2)
    - `revokeSubject revokes that subject's families only; a later save for the subject works`
    - `expired records are dropped`: after consuming at `now > expiresAt`, an internal size accessor shows the record is gone. Expose `size` as a non-exported test getter or check via a re-save. The implementer picks; keep it out of the public type.
  - `MemoryTokenRevocationStore`:
    - `isRevoked is false until revoke, true after`
    - `an entry is forgotten at expiresAt`: `isRevoked(jti, expiresAt)` is false.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/nestjs-auth && npx vitest run sessions`
  Expected: FAIL (modules not found).

- [ ] **Step 3: Implement it.**
  - `MemoryRefreshTokenStore` keeps a `Map<tokenHash, { record, consumed }>` and a `Map<familyId, revokedUntil>`.
  - `consume` does all its reads and writes synchronously before its first `await`. That makes it atomic in one process. Add a `ponytail:` comment naming the single-process ceiling.
  - Expiry pruning happens lazily, on `consume` / `save`.
  - A revoked family is remembered until the latest `expiresAt` seen for it, so a racing `save` stays dead.
  - Store copies (`structuredClone`) so callers can't mutate stored records.

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `cd packages/nestjs-auth && npx vitest run && cd ../.. && pnpm lint && pnpm typecheck`
  Expected: PASS. The `options.validation` specs are unchanged and green.

- [ ] **Step 5: Commit**
  `git commit -m "feat(nestjs-auth): refresh and revocation store ports with memory stores"`

---

### Task 3: `at+jwt` separation; `token_use` removed; `allowGenericTyp`

**Files:**
- Modify: `verification/claims.ts`, `verification/token-verifier.ts`, `authentication.service.ts`, `authentication.module.ts`, `authentication-client.module.ts`, `options.validation.ts`, `interfaces.ts`, `__fixtures__/tokens.ts`, and every spec that uses `token_use`, `allowMissingTokenUse` or the fixtures (`guards/guards.spec.ts`, `authentication*.spec.ts`, `options.validation.spec.ts`, `auth.integration.spec.ts`).

**Interfaces:**
- Consumes: `TypRule` and `SignOptions.typ` / `jwtId` (Task 1).
- Produces:
  - `claims.ts`: `export type ClaimRule = 'strict' | 'generic'` and `assertRequiredClaims(payload, rule)`.
    - `strict`: `sub` is a non-empty string, `exp` a number, `iat` a number, `jti` a non-empty string.
    - `generic`: `sub` + `exp` as in strict; `iat` must be a number and `jti` a non-empty string *when present* (ruling 2).
    - `TOKEN_USE_CLAIM`, `TokenUse` and `TokenUseRule` are deleted.
  - `export const ACCESS_TOKEN_TYP = 'at+jwt'` (in `claims.ts`).
  - The `TokenVerifier` constructor is unchanged in shape, except that `rule: ClaimRule` replaces `TokenUseRule`. The `typ` rule travels inside `VerifyOptions`.
  - The issuer access verifier uses `typ: { values: ['at+jwt'] }` with rule `strict`.
  - The client uses `{ values: ['at+jwt'] }` + `strict` by default. With `allowGenericTyp: true` it uses `{ values: ['at+jwt', 'jwt'], allowMissing: true }` + `generic`.
  - `AuthClientModuleOptions.allowGenericTyp?: boolean` replaces `allowMissingTokenUse`, with strict boolean validation. Passing `allowMissingTokenUse` is not specially handled: unknown keys stay ignored, as today.
  - `AuthenticationService.signAccessToken` signs with `typ: 'at+jwt'` and `jwtId: randomUUID()`. `signRefreshToken` signs with `typ: 'refresh+jwt'` (ruling 6), and the refresh verifier requires `{ values: ['refresh+jwt'] }` + `strict`. `RESERVED_CLAIMS` gains `jti` and drops `token_use`.
  - Fixtures: `signRaw`'s default header `typ` becomes `'at+jwt'`; `claims()` adds `jti: randomUUID()`.

- [ ] **Step 1: Write the failing tests** (update the existing ones and add these):
  - `guards.spec`: `JwtAuthGuard rejects a token with typ JWT`
  - `guards.spec`: `JwtAuthGuard rejects a token without jti / with non-string jti / without iat`
  - `guards.spec`: `JwtClientAuthGuard default rejects typ JWT and a missing typ`
  - `guards.spec`: `JwtClientAuthGuard with allowGenericTyp accepts typ JWT, a missing typ and at+jwt, without jti or iat`
  - `guards.spec`: `JwtClientAuthGuard with allowGenericTyp still rejects a present non-string jti`
  - `auth.integration.spec`: `refresh token sent as Bearer is 401 on issuer and client routes`. The existing test is kept; it now passes on `typ`.
  - `auth.integration.spec`: `access token from signAccessToken has header typ at+jwt and a uuid jti`
  - `options.validation.spec`: `allowGenericTyp must be boolean`; the `allowMissingTokenUse` cases are removed.
  - Delete the tests that asserted the `token_use` claim.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/nestjs-auth && npx vitest run`
  Expected: the new `typ`/`jti` tests FAIL.

- [ ] **Step 3: Implement per the Interfaces block.** The issuer stays on `SIGNING_ALGORITHMS` as today.

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat`
  Expected: all green. The compat fixtures still use `signAccessToken` / `signRefreshToken`, which still exist.

- [ ] **Step 5: Commit**
  `git commit -m "feat(nestjs-auth)!: at+jwt typ separation replaces token_use; allowGenericTyp"`

---

### Task 4: Session API with opaque rotating refresh tokens

**Files:**
- Create: `sessions/session.ts`, `sessions/session.spec.ts`
- Modify: `authentication.service.ts`, `authentication.module.ts`, `options.validation.ts`, `interfaces.ts`, `tokens.ts`, `index.ts`, `guards/index.ts`, `verification/extractors.ts`, `auth.integration.spec.ts`, `authentication.service.spec.ts`, `authentication.module.spec.ts`, `tests/fixtures/app.cjs`, `tests/fixtures/cases.cjs`
- Delete: `guards/refresh.guard.ts`. Delete `fromBodyField` and its tests.

**Interfaces:**
- Consumes: Task 2 stores and `toSeconds`; Task 3's `ACCESS_TOKEN_TYP` and verifier.
- Produces:
  ```ts
  // sessions/session.ts
  export interface IssueSessionOptions { amr: string[]; authTimeSec?: number; scope?: string | string[]; roles?: string[]; claims?: Record<string, unknown> }
  export interface Session { accessToken: string; refreshToken: string; tokenType: 'Bearer'; expiresIn: number; refreshExpiresIn: number } // seconds
  export const RESERVED_CLAIMS: readonly string[]; // iss aud sub exp iat nbf jti amr auth_time scope roles
  export function toSessionData(subject: string, opts: IssueSessionOptions, nowMs: number): SessionData; // validates, throws Error
  export const REFRESH_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;      // 32 bytes base64url
  export function hashRefreshToken(token: string): string;          // sha256 hex

  // AuthenticationService
  issueSession(subject: string, options: IssueSessionOptions): Promise<Session>;
  refreshSession(refreshToken: unknown): Promise<Session>;
  revokeSession(refreshToken: unknown): Promise<void>;
  revokeAllSessions(subject: string): Promise<void>;
  ```
  - `AuthModuleOptions` gains `refreshTokenStore?: RefreshTokenStore` and `sessionMaxAge?: ExpiresIn`, both validated. The store must be an object with `save`, `consume`, `revokeFamily` and `revokeSubject` functions.
  - DI tokens `AUTH_REFRESH_TOKEN_STORE` and `AUTH_CLOCK` (ruling 5) go in `tokens.ts`. `AUTH_CLOCK` is not exported from `index.ts`.
  - With no `refreshTokenStore`, the module provides `new MemoryRefreshTokenStore()` and logs this exact warn: `Using in-memory refresh token store: sessions are not shared across instances and are lost on restart`.
  - Removed: `signAccessToken`, `signRefreshToken`, `JwtRefreshGuard`, `REFRESH_TOKEN_VERIFIER`, `fromBodyField`.
  - `index.ts` exports `Session`, `IssueSessionOptions`, `SessionData`, `RefreshTokenRecord`, `ConsumeResult`, `RefreshTokenStore`, `MemoryRefreshTokenStore`, `TokenRevocationStore` and `MemoryTokenRevocationStore`.

**Behaviour, which the tests pin:**
- **`toSessionData` validation:**
  - `subject` is a non-empty string; `amr` is a non-empty array of non-empty strings; `authTimeSec` defaults to `floor(now/1000)` and, when given, is a non-negative safe integer.
  - `scope` is a non-empty string, or an array of non-empty strings without spaces that is joined with `' '`. `roles` is an array of non-empty strings. `claims` is a plain object.
  - Reserved names and `__proto__` are dropped from the copied claims, using an own-keys copy into a fresh object. Arrays are copied.
  - Errors: `Error('invalid session subject')`, `Error('invalid amr')`, `Error('invalid authTimeSec')`, `Error('invalid scope')`, `Error('invalid roles')`, `Error('invalid claims')`.
- **Access token claims** (signed with `typ: at+jwt`, `jwtId: randomUUID()`, `expiresIn: toSeconds(accessTokenExpiresIn)`): the caller claims, then `sub`, `amr`, `auth_time`, plus `scope` / `roles` when they are set.
- **`issueSession`:** a new `familyId = randomUUID()`. The refresh token is `randomBytes(32).toString('base64url')`. Its `expiresAt` is `min(now + refreshTtlMs, familyDeadline)`, where `familyDeadline = now + toSeconds(sessionMaxAge)*1000` or `Infinity`. `save` the record before returning. `expiresIn = toSeconds(accessTokenExpiresIn)`. `refreshExpiresIn = floor((expiresAt - now)/1000)`.
- **`refreshSession`:**
  1. A non-string or a string that fails `REFRESH_TOKEN_PATTERN` gives 401, with no store call.
  2. `getActiveSigningKey()`. Errors propagate.
  3. `consume(hash, now)`. Errors propagate (ruling 3).
  4. On `invalid`, 401. On `reused`, `revokeFamily(familyId)`, warn `Refresh token reuse detected` (ruling 4), then 401.
  5. On `ok`: the successor's `expiresAt` is `min(now + refreshTtlMs, familyDeadline)`. Carry the family deadline in the record so it survives rotations; extending `RefreshTokenRecord` with `familyExpiresAt?: number` is allowed. If `now >= familyDeadline`, return 401. Sign the access token from the record's session data, `save` the successor with the same `familyId` and session, and return the `Session`.
- **`revokeSession`:** garbage input, or a token that consumes as `invalid`, is a silent no-op. Otherwise, `revokeFamily` the family. Implement it as `consume`, then `revokeFamily` on `ok`/`reused`.
- **`revokeAllSessions(subject)`:** validates `subject` like `issueSession`, then calls `revokeSubject`.

- [ ] **Step 1: Write the failing tests**
  - `session.spec.ts`: one test per validation error above.
  - `session.spec.ts`: `reserved and __proto__ claims are stripped and Object.prototype is untouched` (Review Focus 5).
  - `session.spec.ts`: `scope array is joined with spaces`.
  - `session.spec.ts`: `hashRefreshToken is 64 hex chars and deterministic`.
  - `authentication.service.spec.ts`, with a `MemoryRefreshTokenStore` and an overridden `AUTH_CLOCK`:
    - `issueSession returns Bearer session; access token has typ at+jwt, sub, amr, auth_time, jti; refresh token matches REFRESH_TOKEN_PATTERN`
    - `refreshSession rotates: new tokens differ, old refresh token now fails`
    - `reusing a rotated refresh token revokes the family: the successor fails too, warn logged once with the fixed message`
    - `refresh token expires after refreshTokenExpiresIn (fake clock)`
    - `sessionMaxAge caps the family across rotations (fake clock)`
    - `refreshSession rejects garbage without touching the store` (Review Focus 1): a spy store asserts zero calls for `123`, `undefined`, `'x'.repeat(10_000_000)`, a JWT, and `'a'.repeat(42) + '='`.
    - `store and key-store errors propagate unchanged from refreshSession` (Review Focus 3): the thrown error is the same instance and is not an `UnauthorizedException`. When `getActiveSigningKey` throws, `consume` was not called.
    - `logout racing refresh: revokeSession between consume and save leaves the successor unusable` (Review Focus 2): use a store wrapper that calls `revokeSession` inside `save`.
    - `revokeSession on garbage or unknown tokens resolves without error`
    - `revokeAllSessions revokes all of the subject's families only`
  - `authentication.module.spec.ts`:
    - `warns once at boot when no refreshTokenStore is configured, with the exact message`
    - `no warn with a custom store`
    - `refreshTokenStore and sessionMaxAge are validated`
  - `auth.integration.spec.ts`:
    - `login → refresh → use new access token`
    - `refresh token as Bearer → 401`
    - `access token passed to refreshSession → 401`
    - `logout then refresh → 401`
  - `tests/fixtures/cases.cjs`: replace `signAccessToken` / `signRefreshToken` with `issueSession('u1', { amr: ['pwd'] })`. Keep every assertion, using `session.accessToken` and `session.refreshToken`. Add one case: `refreshSession rotates and the old refresh token is rejected`.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/nestjs-auth && npx vitest run`
  Expected: FAIL (no `issueSession`, `sessions/session.ts` missing).

- [ ] **Step 3: Implement per Interfaces and Behaviour.** Keep `AuthenticationService` thin: the validation and token helpers live in `sessions/session.ts`. Sign through a private helper that takes the already-fetched key.

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm --filter @mik3dev/nestjs-auth check:package && pnpm test:compat`
  Expected: all green. Nest 11 and Nest 12 compat each pass every case, including the new one.

- [ ] **Step 5: Commit**
  `git commit -m "feat(nestjs-auth)!: issueSession with opaque rotating refresh tokens and reuse detection"`

---

### Task 5: Access-token revocation by `jti`

**Files:**
- Modify: `verification/token-verifier.ts`, `authentication.service.ts`, `authentication.module.ts`, `authentication-client.module.ts`, `options.validation.ts`, `interfaces.ts`, `tokens.ts`, related specs

**Interfaces:**
- Consumes: `TokenRevocationStore` (Task 2), `AUTH_CLOCK` (Task 4).
- Produces:
  - `AuthModuleOptions.revocationStore?` and `AuthClientModuleOptions.revocationStore?`. Each is validated as an object with `revoke` and `isRevoked` functions.
  - `TokenVerifier` gains an optional `revocation?: TokenRevocationStore` constructor argument, placed before `now`.
  - After the claims pass, when a store is set and `payload.jti` is a string: `isRevoked(jti, now())` returning true gives 401. A throw gives 401 plus a throttled warn with the exact message `Revocation check failed`. This uses the same 30 s window as `Key resolution failed`, with its own timer.
  - When a store is set and `jti` is absent (generic mode only), the check is skipped.
  - `AuthenticationService.revokeAccessToken(payload: JwtPayload): Promise<void>`:
    - without a store: `Error('revocationStore is not configured')`;
    - `jti` not a non-empty string, or `exp` not a number: `Error('payload must have jti and exp')`;
    - otherwise `revoke(jti, exp * 1000)`.
  - DI token `AUTH_REVOCATION_STORE` (value `undefined` when unset).
  - `JwtPayload` gains `amr?: string[]`, `auth_time?: number`, `scope?: string` and `roles?: string[]`.

- [ ] **Step 1: Write the failing tests**
  - `guards.spec`: `a revoked jti is 401 on issuer and client guards`
  - `guards.spec`: `revocation store error is 401 and warns 'Revocation check failed' at most once per 30 s`, using the existing fake-clock pattern of the key-resolution throttle test.
  - `guards.spec`: `generic-mode token without jti skips the revocation check`
  - `authentication.service.spec`: `revokeAccessToken without store throws the fixed message`
  - `authentication.service.spec`: `revokeAccessToken with bad payload throws`
  - `authentication.service.spec`: `revokeAccessToken stores jti until exp*1000`
  - `auth.integration.spec`: `revokeAccessToken(request.user) → same token 401 on next request; a fresh issueSession token still 200`
  - `options.validation.spec`: `revocationStore shape is validated on both modules`

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/nestjs-auth && npx vitest run`
  Expected: the new tests FAIL.

- [ ] **Step 3: Implement per Interfaces.**

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat`
  Expected: all green.

- [ ] **Step 5: Commit**
  `git commit -m "feat(nestjs-auth): optional access-token revocation by jti"`

---

### Task 6: Docs

**Files:**
- Modify: `packages/nestjs-auth/README.md`, `packages/auth-crypto/README.md`, `CLAUDE.md`, `docs/specs/2026-12-13-revamp-design.md` (§9: mark phase 3 done; drop "boot validation, single async factory" from phase 3 as done earlier)

- [ ] **Step 1: Update the nestjs-auth README.**
  - A "Sessions" section with a login controller calling `issueSession(user.id, { amr: ['pwd'] })`, a refresh controller (`POST /auth/refresh` reading `body.refresh_token` and calling `refreshSession`), and a logout controller (`revokeSession`).
  - Store ports and the memory default warning.
  - `sessionMaxAge`, `revocationStore` + `revokeAccessToken`, and the logout window: access tokens live until `exp`.
  - Strict reuse detection: concurrent refreshes log the user out.
  - Session data is frozen at login; use `revokeAllSessions` after a role or password change.
  - `allowGenericTyp`.
  - A breaking-changes list: `token_use` is removed; `signAccessToken`, `signRefreshToken`, `JwtRefreshGuard` and `allowMissingTokenUse` are removed; refresh tokens are opaque.

- [ ] **Step 2: Update the auth-crypto README:** `typ` / `jwtId` sign options and the `TypRule` verify option.

- [ ] **Step 3: Update `CLAUDE.md`.**
  - In "What this is": phases 1, 1.5, 2 and 3 are done.
  - Token rules: replace the `token_use` bullet with the `typ` / claim rules (strict vs generic), refresh token format, hashing, rotation, reuse revocation, failure mapping (401 vs propagate), and revocation.
  - Architecture: `sessions/`, the absence of a refresh guard, and the `AUTH_CLOCK` test seam.

- [ ] **Step 4: Verify**
  Run: `pnpm lint && pnpm typecheck && pnpm test`
  Run: `grep -rn "token_use\|signRefreshToken\|JwtRefreshGuard\|allowMissingTokenUse" packages/*/src packages/*/README.md CLAUDE.md tests`
  Expected: the checks are green. The grep matches only the README breaking-changes list.

- [ ] **Step 5: Commit**
  `git commit -m "docs: phase 3 sessions, typ separation and revocation"`
