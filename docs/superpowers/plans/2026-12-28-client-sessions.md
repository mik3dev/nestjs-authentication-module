# Sessions for several clients and APIs: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** an issuer can give a session a client, an audience and a login id, issue an access token alone, and refuse a refresh token presented by another client without using it up.

**Architecture:** the three values live in `SessionData`, so every refresh repeats them. Building the claims and signing are shared by sessions and lone access tokens. The client is compared after a new read-only `find` of the store and before `consume`, which stays the only atomic step.

**Tech Stack:** TypeScript 6, NestJS 11 and 12, Vitest, Postgres in the example.

**Spec:** `docs/superpowers/specs/2026-12-27-oauth-sessions-and-503-design.md`, part 2.

## Global Constraints

- Errors, exact: `invalid clientId`, `invalid audience`, `invalid loginId`, `claim "sid" is reserved: use the loginId option`, `claim "nbf" is reserved` (no option sets it), `refreshTokenStore must expose save(), find(), consume(), revokeFamily() and revokeSubject()`.
- Warn, exact: `Refresh refused: client mismatch`, at most once per 30 s, without ids. A mismatch is the same `UnauthorizedException('Unauthorized')` as any other failure and emits no event.
- `SessionData.clientId`, `.audience`, `.loginId` and `reused.clientId` are required keys of type `string | undefined`. `undefined`, `null` or missing when read = not given.
- The default audience is never stored.
- No new runtime dependency, no new event, no new exported value (types only).
- Every new option goes into the `Record<keyof Options, true>` lists.

## Review Focus

1. A request value that is not the client's string (`['app-1']`, `{}`, `''`, `null`) with a live token, a used one, and a session without a client: 401 and nothing consumed, never a 500. Task 4.
2. A store that answers `reused` with `clientId` missing, `undefined`, `null` or `''`: still a replay, the family ends. Task 4.
3. A stored session from before this change (no new keys): refreshes as before, default audience, no `client_id` or `sid`. Tasks 1 and 4.
4. Two refreshes at once with the right client: `find` says `ok` to both, `consume` to one; the other is a replay as today. Task 4.
5. A database created by an older version of the example: the column is added, old used rows are replays. Task 3.

---

### Task 1: client, audience and login id in a session

**Files:** `packages/nestjs-auth/src/sessions/session.ts`, `sessions/refresh-token-store.ts` (type only), `authentication.service.ts`, `interfaces.ts`; tests `sessions/session.spec.ts`, `authentication.service.spec.ts`.

**Interfaces:** `IssueSessionOptions` gains `clientId?`, `audience?`, `loginId?: string`. `Session` gains `sessionId: string`, `jti: string`, `exp: number`, `scope?: string`. `JwtPayload` gains `client_id?`, `sid?: string`.

- [x] Failing tests: the claims of an issued and of a refreshed token have the three values; the store gets the audience only when it was given; changing the module audience takes effect on refresh for a session without one; each invalid value throws its message and stores nothing; `Session` ids equal the decoded token, the event's `sessionId` and the record's `familyId`; `scope` is a string for a list and absent without one; every reserved name in `claims` throws its message; a stored session with reserved names in `claims` still refreshes without them.
- [x] Run them, see them fail for the missing behaviour.
- [x] Implement. `RESERVED_CLAIMS` becomes a map from the claim to the option that sets it.
- [x] Run the package tests, typecheck, lint.

### Task 2: `issueAccessToken`

**Files:** `sessions/session.ts`, `authentication.service.ts`, `index.ts` (types); test `authentication.service.spec.ts`.

**Interfaces:** `issueAccessToken(subject: string, options?: IssueAccessTokenOptions): Promise<IssuedAccessToken>`. `IssueAccessTokenOptions` is `IssueSessionOptions` with `amr` optional. `IssuedAccessToken` is `{ accessToken, tokenType, expiresIn, jti, exp, scope? }`, and `Session` extends it.

- [x] Failing tests: the token passes the issuer's guard rules (`typ`, `jti`, `iat`, `exp`); no `amr` or `auth_time` without options; `authTimeSec` alone sets `auth_time`; `amr` alone sets both; `amr: []` throws `invalid amr`; no store call and no event; the lifetime ignores `sessionMaxAge`; an unknown option throws.
- [x] Implement, run.

### Task 3: `find` and the client of a used token

**Files:** `sessions/refresh-token-store.ts`, `options.validation.ts`, `examples/auth-server/src/storage/pg/schema.sql`, `pg-refresh-token.store.ts`, `store.contract.ts`, `pg-stores.spec.ts`; tests `sessions/stores.spec.ts`, `options.validation.spec.ts`.

**Interfaces:** `RefreshTokenStore.find(tokenHash: string, now: number): Promise<ConsumeResult>`; `reused` gains `clientId: string | undefined`.

- [x] Failing contract tests (memory and Postgres): `find` equals `consume` for live, used, expired, unknown and revoked tokens and for a non-finite clock; `find` before and after changes nothing, not even the last use of a used token; the session with the three fields comes back unchanged; a used token brings back its client, and `undefined` without one.
- [x] Failing tests: a store without `find` fails boot with the exact message; a table created without the column is migrated.
- [x] Implement: `client_id text` through `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`. Build, run both stores.

### Task 4: the client check

**Files:** `authentication.service.ts`, `sessions/session.ts` (comparison), `index.ts` (type); test `authentication.service.spec.ts`.

**Interfaces:** `refreshSession(refreshToken: unknown, options?: ClientCheckOptions)`, `revokeSession(refreshToken: unknown, options?: ClientCheckOptions)`, `ClientCheckOptions = { clientId: unknown }` (it comes from a request). Order in refresh: signing key, `find`, compare, `consume`.

- [x] Failing tests: the table of the design (live and used token, session with and without client, presented client equal, different, missing, not a string); after a mismatch the owner still refreshes; a mismatch calls neither `consume` nor `revokeFamily`, emits nothing, and warns once per 30 s; `find` that throws propagates and nothing is used up; the four replay answers of review focus 2; revoke with and without the second argument.
- [x] Implement, run everything.

### Task 5: documents and example

- [x] `packages/nestjs-auth/README.md` (breaking changes since `1.0.0-alpha.4`, Sessions, a section for several clients with the SQL pattern to end the sessions of a login or a client in the app's own transaction, API tables), root `README.md` if it lists the store methods, the skill, `CLAUDE.md`, `docs/specs/2026-12-13-revamp-design.md` section 15, `.changeset/client-sessions.md` (`@mik3dev/nestjs-auth`, patch). `examples/auth-server` uses `session.jti` and `session.exp` in place of decoding its own token.
- [x] Full verification, deliberate errors, independent review, pull request that closes #48 and #49.
