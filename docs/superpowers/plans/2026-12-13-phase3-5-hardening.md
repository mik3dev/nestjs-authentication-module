# Phase 3.5 — Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the findings of the independent code and security reviews of `feat/phase3-tokens`:
- memory-store DoS and growth;
- removed options silently ignored;
- ID tokens in generic mode;
- access tokens outliving `sessionMaxAge`;
- non-JSON claims burning tokens;
- doc errors;
- no compat coverage of revocation.

**Architecture:** Same branch (`feat/phase3-tokens`). There are three tasks:
1. The stores (`sessions/refresh-token-store.ts`, `sessions/token-revocation-store.ts`).
2. Service and options (`authentication.service.ts`, `sessions/session.ts`, `verification/claims.ts`, `options.validation.ts`).
3. Compat fixtures and docs.

**Tech Stack:** TypeScript 6, NestJS 11/12, Vitest, `node:test` compat apps.

**Spec:** `docs/superpowers/specs/2026-12-13-phase3-tokens-design.md` (binding §2 anti-goals). The findings this plan fixes are listed per task.

## Global Constraints

- Same as `docs/superpowers/plans/2026-12-13-phase3-tokens.md` Global Constraints:
  - Node `>=22.12.0`, Nest `^11.0.0 || ^12.0.0`, no new runtime dependencies, coverage ≥ 80%;
  - never log or return tokens, hashes, claims, `jti`s, subjects or key material;
  - every refresh failure is `UnauthorizedException('Unauthorized')`;
  - programmer errors are a plain `Error` with a fixed message;
  - conventional commits ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, pre-commit hook green, never `--no-verify`.
- Do not weaken any existing security test. Existing race tests (logout vs refresh, reuse, concurrent consume) must keep passing unchanged, except where a task says otherwise.

## Review Focus

1. **Refresh in a loop for a long time on the memory store.** Memory per family must stay bounded by the number of rotations inside the refresh TTL, each holding only a small marker (no session copy). Test: Task 1.
2. **Random 43-character refresh tokens flooding `refreshSession`.** Each call must do O(1) amortized work, not a full scan. Test: Task 1, via the prune-run counter.
3. **`revokeAllSessions` during a refresh whose predecessor just expired.** The in-flight successor must be dead. Test: Task 1.
4. **A Cognito ID token (`typ: JWT`, `token_use: 'id'`) on a generic-mode client.** It must be rejected. Test: Task 2.
5. **An upgraded app still passing `allowMissingTokenUse`.** Boot must fail with a hint, not hand out silent 401s. Test: Task 2.

## Planning rulings

1. **Pruning is amortized, not timer-based.** Each store prunes at most once per `PRUNE_INTERVAL_MS = 60_000`, using the `now` passed into `consume` / `isRevoked`. `save` has no clock, so it does not prune. Why: no timers to clean up in tests or on shutdown. Cost: a save-only workload grows until the next consume, which is bounded by real traffic.
2. **Consumed records become slim markers.** The marker is `{ familyId, subject, expiresAt, familyExpiresAt?, consumedAt }`, with no `session` and no `tokenHash` copy (the map key is the hash). A marker is kept until `max(expiresAt, consumedAt + IN_FLIGHT_GRACE_MS)`, the existing 5 min constant. This fixes the `revokeSubject` in-flight race and the memory growth.
3. **The fixed 5 min grace stays.** Its limit is documented: a successor `save` stalled more than 5 min after the consume, on a revoked family, is stored live. Rejected alternative: a store-side timeout. Cost: only a pathologically stalled issue path.
4. **No family id in the reuse log.** The no-ids-in-logs rule stands. Cost: incident correlation is weaker.
5. **No store conformance test kit in this phase.** It is a follow-up.

---

### Task 1: Memory store hardening

**Files:**
- Modify: `packages/nestjs-auth/src/sessions/refresh-token-store.ts`, `packages/nestjs-auth/src/sessions/token-revocation-store.ts`
- Test: `packages/nestjs-auth/src/sessions/stores.spec.ts`

**Interfaces:**
- The public port types and class names are unchanged.
- Internal: `PRUNE_INTERVAL_MS = 60_000`, defined in each store file and not exported from `index.ts`.
- Tests read the internal state the same way as today, through a test-local helper on private fields. Add a private `pruneRuns` counter for tests.

- [ ] **Step 1: Write the failing tests**
  - `consumed record keeps no session data`: after `consume` returns `ok`, the internal entry for that hash has no `session` property. The returned record still carries the full session.
  - `a consumed marker still detects reuse and revokeSubject`: after `consume` returns `ok`, a second consume returns `reused` with the `familyId`. `revokeSubject(subject)` then revokes that family, and a successor saved afterwards consumes as `invalid`.
  - `revokeSubject catches an in-flight successor whose predecessor just expired` (Review Focus 3, the security probe S1):
    1. `save(A)` with `expiresAt` 5000, then `consume(A, 4999)`;
    2. `consume('other', 6000)` triggers a prune at `t ≥ PRUNE_INTERVAL_MS` from the last prune, so drive the clock past the interval;
    3. `revokeSubject('u1')`;
    4. `save(B)` with the same family and `expiresAt` far later, then `consume(B)` → `invalid`.
  - `prune runs at most once per interval`: 1000 consumes of random hashes inside one 60 s window give `pruneRuns === 1`. One more consume at `+60_000` gives 2.
  - `expired markers are dropped after max(expiresAt, consumedAt + grace)`: a marker with `expiresAt` 5000, consumed at 4000, is still present on a prune at 4000 + 299_999, and gone on a prune at or after 4000 + 300_000. Drive the clock so a prune actually runs.
  - `memory per family is bounded by rotations within TTL`: 1000 sequential rotations of one family, each consumed then its successor saved, leave at most 1000 internal entries, none of them carrying `session`.
  - `MemoryTokenRevocationStore prunes at most once per interval`: same counter pattern. An expired entry is still reported as not revoked even before a prune runs, because `isRevoked` checks `expiresAt <= now` per entry.
  - Every existing `stores.spec.ts` test stays and passes. Where a test asserted exact prune timing that the interval changes, adjust only its clock values, never its assertion of revoked or invalid outcomes, and note each such edit in the report.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/nestjs-auth && npx vitest run stores`
  Expected: the new tests FAIL.

- [ ] **Step 3: Implement it.** Follow rulings 1 and 2.
  - The `consume` → `ok` path returns a `structuredClone` of the full record, then replaces the entry with the slim marker.
  - Revoked-family and tombstone logic keeps today's semantics, including the bounded pending horizon. The marker's `consumedAt` replaces `lastConsumeAt`.
  - Add a `ponytail:` comment at the prune with its ceiling: amortized full scan; switch to an expiry heap if it shows up in profiles.

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `pnpm lint && pnpm typecheck && pnpm test`
  Expected: all green.

- [ ] **Step 5: Commit**
  `git commit -m "fix(nestjs-auth): amortized pruning and slim consumed markers in memory stores"`

---

### Task 2: Service and option hardening

**Files:**
- Modify: `packages/nestjs-auth/src/options.validation.ts`, `verification/claims.ts`, `authentication.service.ts`, `sessions/session.ts`, `interfaces.ts`
- Test: `options.validation.spec.ts`, `guards/guards.spec.ts`, `authentication.service.spec.ts`, `sessions/session.spec.ts`

**Interfaces / behaviour (exact values):**
- **Client options:** an own key `allowMissingTokenUse` (any value) fails with `allowMissingTokenUse was removed; use allowGenericTyp`.
- **Issuer options:** an own key `allowGenericTyp` fails with `allowGenericTyp is an AuthenticationClientModule option`.
- **Generic claim rule:** a present `token_use` must equal `'access'`, otherwise 401. This replaces today's `!== 'refresh'` check, so `'id'`, `'refresh'` and `123` are all rejected. An absent `token_use` passes.
- **Access TTL capped by the family deadline** (both `issueSession` and `refreshSession`): `expiresIn = min(toSeconds(accessTokenExpiresIn), floor((familyExpiresAt - now) / 1000))` when `familyExpiresAt` is set. In `refreshSession`, `familyExpiresAt - now < 1000` gives 401 instead of issuing. The same `expiresIn` value is passed to `signJwt` and returned. `refreshExpiresIn` is never 0, by the same `< 1000` rule.
- **`toSessionData` claims:** every value, recursively, must be a string, a finite number, a boolean, `null`, an array, or a plain object. Anything else throws `Error('invalid claims')`: `BigInt`, a function, a symbol, `undefined`, `NaN`, `Infinity`, a `Date` or a class instance. Depth is capped at 32 with the same error.

- [ ] **Step 1: Write the failing tests**
  - `options.validation.spec`: `client rejects allowMissingTokenUse with the migration hint` (values `true` and `false`), and `issuer rejects allowGenericTyp with the hint`.
  - `guards.spec`: `generic mode rejects token_use id` (Review Focus 4: `typ: JWT`, `token_use: 'id'`, otherwise valid, gives 401). Also `generic mode rejects token_use 123`, and `generic mode accepts absent token_use and token_use access`.
  - `authentication.service.spec`:
    - `access expiresIn and JWT exp are capped by sessionMaxAge`: access 15 m, `sessionMaxAge` 10 m, with the fake clock advanced 9 m before a refresh. Then `expiresIn` is at most 60 and `exp - iat` is at most 60.
    - `refresh with less than 1 s to the family deadline is 401`.
  - `session.spec`: one test per rejected claim value listed above, plus nested cases (`{ a: { b: 1n } }`, `[() => 1]`) and the depth cap. Accepted: nested plain objects, arrays, and `null`.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd packages/nestjs-auth && npx vitest run`
  Expected: the new tests FAIL.

- [ ] **Step 3: Implement it per the exact values above.** Update the `allowGenericTyp` TSDoc in `interfaces.ts` to state the `token_use` rule.

- [ ] **Step 4: Run the tests to verify they pass**
  Run: `pnpm lint && pnpm typecheck && pnpm test`
  Expected: all green.

- [ ] **Step 5: Commit**
  `git commit -m "fix(nestjs-auth): reject removed options, non-access token_use in generic mode, cap access TTL by sessionMaxAge, JSON-only claims"`

---

### Task 3: Compat revocation case and docs

**Files:**
- Modify: `tests/fixtures/app.cjs`, `tests/fixtures/cases.cjs`, `packages/nestjs-auth/README.md`, `CLAUDE.md`, `packages/nestjs-auth/src/sessions/session.ts` (TSDoc only)

- [ ] **Step 1: Write the compat case.**
  - `app.cjs`: register the issuer with `revocationStore: new auth.MemoryTokenRevocationStore()`.
  - `cases.cjs` new case `revokeAccessToken denies the same token on the next request`:
    1. `issueSession`, then `GET /me` with the token gives 200;
    2. `revokeAccessToken(payload)`, with the payload taken from the `/me` response body;
    3. the same token on `/me` gives 401;
    4. a fresh session's token gives 200.

- [ ] **Step 2: Run it to verify it works on built dist**
  Run: `pnpm build && pnpm test:compat`
  Expected: Nest 11 and Nest 12 each pass every case, including the new one.

- [ ] **Step 3: Update the docs** (accuracy against the code is the bar):
  - **README:**
    - The service does not set `nbf`; it is dropped from caller claims.
    - Reconcile the two breaking-change notes (≈ lines 50 and 60): rejected by default; a client with `allowGenericTyp` accepts typ-less tokens.
    - Generic mode requires a present `token_use` to be `access` (so ID tokens marked `token_use: 'id'` are rejected), and an ID token without `token_use` but with a matching `aud` is still accepted. Configure `audience` so ID tokens cannot match.
    - Access tokens use RFC 9068's `typ: at+jwt` and `jti`, but not its full claim profile (no `client_id`).
    - The access TTL is capped by `sessionMaxAge`.
    - Rate-limit the refresh endpoint.
    - Memory store notes: amortized pruning, slim consumed markers, and the 5 min in-flight grace limit (ruling 3).
    - The removed options now fail boot with a hint.
  - **`CLAUDE.md` token rules:** same facts, in its terse style.
  - **`session.ts`:** the `IssueSessionOptions.claims` TSDoc lists the reserved names inline instead of pointing to the unexported `RESERVED_CLAIMS`, and states the JSON-only rule.

- [ ] **Step 4: Verify**
  Run: `pnpm lint && pnpm typecheck && pnpm test && pnpm --filter @mik3dev/nestjs-auth check:package`
  Expected: all green.

- [ ] **Step 5: Commit**
  `git commit -m "test(compat): revocation case; docs: phase 3.5 hardening"`
