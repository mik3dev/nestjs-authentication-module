# Phase 5 Passwords (`@mik3dev/auth-password`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** New zero-dependency package `@mik3dev/auth-password`: Argon2id hasher (pepper, rehash, dummy verify, concurrency cap), NIST policy check with HIBP, unbiased password / passphrase generators.

**Architecture:** Framework-agnostic package next to `auth-crypto`, same toolchain. One internal `runArgon2` wrapper over native `crypto.argon2` (the only place argon2 is called, mocked in tests to count calls); PHC parse/format isolated in `phc.ts`; `createPasswordHasher` composes them with a semaphore.

**Tech Stack:** TypeScript 6, `node:crypto` (`argon2`, `createHmac`, `createHash`, `randomInt`, `randomBytes`, `timingSafeEqual`), global `fetch`, tsdown, vitest 5.

**Spec:** `docs/superpowers/specs/2026-12-13-phase5-passwords-design.md` (read it; it is the authority). Parent: `docs/specs/2026-12-13-revamp-design.md` §5.

## Global Constraints

- Package `packages/auth-password`, name `@mik3dev/auth-password`, version `1.0.0-alpha.0`, MIT, `"type": "module"`, `sideEffects: false`, `engines.node: ">=24.7.0"`, **no `dependencies`**.
- Mirror `packages/auth-crypto` for `package.json` fields/scripts/exports, `tsdown.config.mjs` (but `target: 'node24'`), `vitest.config.ts` (≥ 80 % every metric), `tsconfig.json`.
- Errors never contain the password, pepper, hash, or option values. Exact messages: `'invalid password hasher options'`, `'invalid password'`, `'@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)'`, `'breach check failed'`.
- Defaults: memoryKiB 19456, passes 2, parallelism 1; option bounds memory 19456–1048576 (1 GiB), passes 2–64, parallelism 1–16, maxConcurrency integer 1–256 default `os.availableParallelism()`; salt 16 bytes, tag 32 bytes, argon2id v=0x13.
- Password input: string, NFKC, non-empty, ≤ 1024 UTF-8 bytes after NFKC.
- Async argon2 only (callback `crypto.argon2`), never `argon2Sync` in `src/`.
- Every commit passes the husky hook (`pnpm lint && pnpm typecheck && pnpm test`); never `--no-verify`. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Bash: `source ~/.nvm/nvm.sh && nvm use 24` first.

## Review Focus

1. Planted stored hash with huge `m`/`t` or a `p` / salt length that breaks Node's argon2 input rules: `verify` must return false without calling argon2 (Task 2 bounds table, Task 3 test).
2. `verify` on wrong-type inputs (`undefined` hash, number password) from untyped JS callers: false, no throw (Task 3 test).
3. `checkPassword` with a breached checker that throws under fail-open misuse (custom checker rejects): problem propagates, never reported `ok: true` (Task 4 test).
4. `generatePassword` with an alphabet of combining marks / emoji (multi-code-unit): length counted and picked per code point, not UTF-16 unit (Task 5 test).
5. Semaphore when the argon2 call rejects (resource error): slot released, queued calls still run, error propagates (Task 3 test).

---

### Task 1: Package scaffold, input normalization, argon2 wrapper

**Files:**
- Create: `packages/auth-password/{package.json,tsconfig.json,tsdown.config.mjs,vitest.config.ts,README.md}` (README stub, filled in Task 6)
- Create: `packages/auth-password/src/{index.ts,normalize.ts,argon2.ts}`
- Test: `packages/auth-password/src/{normalize.spec.ts,argon2.spec.ts}`
- Modify: `pnpm-lock.yaml` (via `pnpm install`), `.github/workflows/ci.yml` (Node 22 filter)

**Interfaces:**
- Produces: `normalizePassword(input: unknown): Buffer | undefined` (NFKC UTF-8 bytes; `undefined` for non-string, empty, or > 1024 bytes); `MAX_PASSWORD_BYTES = 1024`; `nfkc(s: string): string`.
- Produces: `runArgon2(p: { message: Buffer; nonce: Buffer; memory: number; passes: number; parallelism: number; tagLength: number }): Promise<Buffer>` (argon2id, wraps callback `crypto.argon2`); `assertArgon2Available(): void` (throws the Node-version error when `typeof crypto.argon2 !== 'function'`).

- [ ] **Step 1:** Scaffold package files mirroring auth-crypto (devDependencies the same set and versions as auth-crypto; no dependencies). `pnpm install`. Root scripts already pick up `packages/*`.
- [ ] **Step 2: Failing tests**
  - `normalize.spec.ts`: `'é'` composed (`'é'`) and decomposed (`'é'`) give equal buffers; `'ﬁ'` → `'fi'`; `''`, `42`, `undefined`, `null` → `undefined`; 1024-byte ASCII string → buffer length 1024; 1025 bytes → `undefined`; a string of 342 `'€'` (3 bytes each = 1026) → `undefined`.
  - `argon2.spec.ts` KATs:
    - platform pin: raw `crypto.argon2('argon2id', …)` (RFC 9106 §5.3 needs `secret` / `associatedData`, which `runArgon2` does not take) with secret `03`×8, ad `04`×12, password `01`×32, salt `02`×16, m=32, t=3, p=4, tag 32 equals hex `0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659` (pins the platform), and
    - `runArgon2({ message: Buffer.from('password'), nonce: Buffer.from('somesalt'), memory: 65536, passes: 2, parallelism: 1, tagLength: 32 })` base64 (no padding) equals `CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc` (argon2 reference vector).
    - `assertArgon2Available` throws the exact message when `crypto.argon2` is stubbed to `undefined` (`vi.spyOn` / property redefine on the default `node:crypto` import inside the module — implementer picks a working stub).
- [ ] **Step 3:** Run `pnpm --filter @mik3dev/auth-password test` — FAIL (modules missing).
- [ ] **Step 4:** Implement `normalize.ts`, `argon2.ts`. `index.ts` exports nothing public yet (export `{}`) — public exports are added by later tasks.
- [ ] **Step 5:** Tests PASS.
- [ ] **Step 6: CI** — in `.github/workflows/ci.yml` job `ci`, replace `- run: pnpm test` with two steps: `pnpm test` when `matrix.node != 22`, and on 22 `pnpm -r --filter "./packages/*" --filter "!@mik3dev/auth-password" test` plus a step `echo "auth-password skipped on Node 22 (requires >= 24.7.0)"`. Add `pnpm --filter @mik3dev/auth-password check:package` after the other two check:package steps. (Floor smoke job is Task 6.)
- [ ] **Step 7: Commit** `feat(auth-password): scaffold package, NFKC input and native argon2id wrapper`.

### Task 2: PHC string parse / format

**Files:** Create `src/phc.ts`; Test `src/phc.spec.ts`.

**Interfaces:**
- Produces: `interface PhcHash { m: number; t: number; p: number; pv?: string; salt: Buffer; tag: Buffer }`; `formatPhc(h: PhcHash): string`; `parsePhc(s: unknown, limits: { maxM: number; maxT: number }): PhcHash | undefined`.
- Format: `$argon2id$v=19$m=<m>,t=<t>,p=<p>[,pv=<id>]$<salt b64 no pad>$<tag b64 no pad>`.

- [ ] **Step 1: Failing tests** — round trip with and without `pv`; parses the reference string `$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc` (limits maxM 262144, maxT 16). `it.each` → `undefined`: non-string; `argon2i` / `argon2d`; `v=16`; missing `v`; fields reordered (`t=2,m=...`); duplicate key; unknown key (`data=..`, `keyid=..`); `pv` failing `^[A-Za-z0-9_-]{1,32}$`; leading zeros / sign / decimals in ints (`m=019456`, `t=+2`, `p=1.0`); t=0; p=0; p=17; m < 8·p; m > maxM; t > maxT; salt decodes to 7 or 65 bytes; tag 15 or 65 bytes; base64 with padding `=` or invalid chars or non-canonical trailing bits (re-encode must equal input); extra `$` segment; trailing whitespace; length > 512 chars (my call: cheap reject before regex).
- [ ] **Step 2:** Run — FAIL.
- [ ] **Step 3:** Implement with one anchored regex plus integer checks `^(0|[1-9][0-9]{0,9})$`; base64 via `Buffer.from(x, 'base64')` + canonical re-encode check (`toString('base64').replace(/=+$/, '') === x`).
- [ ] **Step 4:** PASS. **Step 5: Commit** `feat(auth-password): strict PHC argon2id string parse and format`.

### Task 3: `createPasswordHasher`

**Files:** Create `src/hasher.ts`, `src/semaphore.ts`, `src/pepper.ts`; Test `src/hasher.spec.ts`, `src/semaphore.spec.ts`; Modify `src/index.ts`.

**Interfaces:**
- Consumes: Task 1 `normalizePassword`, `runArgon2`, `assertArgon2Available`; Task 2 `parsePhc`, `formatPhc`.
- Produces (public, exported from `index.ts`): `createPasswordHasher(options?: PasswordHasherOptions): PasswordHasher`, types `PasswordHasherOptions`, `PepperInput`, `PasswordHasher` exactly as spec §5.1 (incl. `allowUnpepperedHashes?: boolean`, `maxConcurrency?: number`).
- Internal: `createSemaphore(max: number): <T>(fn: () => Promise<T>) => Promise<T>` (FIFO, releases on reject); `applyPepper(secret: Buffer, password: Buffer): Buffer` (HMAC-SHA-256).

- [ ] **Step 1: Failing tests** (`hasher.spec.ts`, mock `./argon2` with `vi.mock` wrapping the real one to count calls and in-flight; use `memoryKiB: 19456` real params — ~26 ms each is fine):
  - round trip true; wrong password false; two hashes of same password differ; output matches `^\$argon2id\$v=19\$m=19456,t=2,p=1\$`.
  - verifies the reference PHC string above for `'password'` (no pepper hasher).
  - options: `it.each` invalid → throws `'invalid password hasher options'` with no secret / value in message: memoryKiB 19455, 1048577, 19456.5; passes 1, 65; parallelism 0, 17; maxConcurrency 0, 257, 1.5; pepper secret 31 bytes; duplicate ids; bad id `'a b'`; two `current`; two peppers none current; `allowUnpepperedHashes` non-boolean.
  - Node error: with `assertArgon2Available` mocked to throw, `createPasswordHasher()` throws the Node message.
  - `hash`: `''`, 1025-byte, non-string → rejects `'invalid password'`, argon2 not called.
  - pepper: hasher with pepper `{id:'p1'}` emits `pv=p1`; a no-pepper hasher returns false for that hash; rotated hasher `[p1, p2 current]` verifies the p1 hash and `needsRehash` true; hasher with only p2 → false.
  - unpeppered: hash from no-pepper hasher, verified by pepper hasher → false (default) and true with `allowUnpepperedHashes: true`; `needsRehash` true in both.
  - `pv` hash verified by a hasher with no peppers → false.
  - `needsRehash`: false for own fresh hash; true when hasher params raised (m, t, or p); false when hasher params lowered; true for malformed.
  - params from hash: hash made with `passes: 3` verifies under a `passes: 2` hasher.
  - stored bounds: hash string with `m=262145` under a 19456 hasher → false and argon2 call count 0; with hasher memoryKiB 524288 a stored `m=524288` parses (ceiling = max(current, 262144)); `t=17` under passes 2 → false, 0 calls.
  - dummy cost: `verifyDummy('x')` resolves `false` with exactly 1 argon2 call; malformed-hash `verify`, unknown-pv `verify`, unpeppered-rejected `verify`, and invalid-password `verify` each make exactly 1 argon2 call and resolve false.
  - wrong types (Review Focus 2): `verify(undefined as any, 'pw')`, `verify(hash, 42 as any)` → false, no throw.
  - NFKC: hash of `'é'` verifies `'é'`.
  - concurrency: `maxConcurrency: 2`, 5 parallel `hash` calls → max in-flight observed 2, all resolve.
  - resource error (Review Focus 5): mocked `runArgon2` rejects once → that `verify` rejects with the same error (not false), next call still succeeds.
  - `semaphore.spec.ts`: FIFO order with deferred promises; slot released after a rejection.
- [ ] **Step 2:** Run — FAIL.
- [ ] **Step 3: Implement** `hasher.ts`. Key rules not determined by tests: comparison via `crypto.timingSafeEqual` (lengths equal by construction: recompute with stored tag length); dummy work = `runArgon2` with current params on a fixed module-level 16-byte salt and a fixed message; stored-hash limits `maxM = Math.max(memoryKiB, 262144)`, `maxT = Math.max(passes, 16)`; resolved options frozen; secrets copied into private Buffers (caller's arrays not retained). Every argon2 call goes through the semaphore.
- [ ] **Step 4:** PASS, coverage ≥ 80 %. **Step 5: Commit** `feat(auth-password): argon2id hasher with pepper rotation, rehash, dummy verify and concurrency cap`.

### Task 4: Policy and HIBP breach checker

**Files:** Create `src/policy.ts`, `src/hibp.ts`; Test `src/policy.spec.ts`, `src/hibp.spec.ts`; Modify `src/index.ts`.

**Interfaces:**
- Consumes: Task 1 `nfkc`, `MAX_PASSWORD_BYTES`.
- Produces (public): `checkPassword`, `PasswordPolicyOptions`, `PasswordProblem`, `PasswordCheckResult`, `BreachChecker`, `hibpBreachChecker`, `HibpOptions` exactly as spec §5.2 / §5.3.

- [ ] **Step 1: Failing tests**
  - policy: 7 code points → `too_short`; 8 → ok; 65 → `too_long`; maxLength 128 allows 100; `'🔒'.repeat(8)` (8 code points, 16 UTF-16 units) is ok at min 8; spaces-only of length 8 ok; NFKC applied before counting (`'ﬁ'` counts 2); `forbiddenWords: ['Alice']` rejects `'xxALICExxyy'` (`contains_forbidden_word`), `['al']` ignored; options invalid → throws (minLength < 1, maxLength < 64, maxLength < minLength); non-string password → `{ ok: false, problems: ['too_short'] }`; > 1024 bytes → `too_long`; breach checker not called when another problem exists; called and `breached` added when true; a checker that rejects → `checkPassword` rejects (Review Focus 3).
  - hibp (fake `fetch`): `'password'` SHA-1 `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8` → request URL `https://api.pwnedpasswords.com/range/5BAA6`, header `Add-Padding: true`, `redirect: 'error'`, an `AbortSignal`; body line `1E4C9B93F3F0682250B6CF8331B7EE68FD8:3` → true; same suffix `:0` → false; `minCount: 5` with count 3 → false; miss → false; status 500 / timeout (fake fetch never resolves, `timeoutMs: 20`) / fetch rejects / body > 1 MiB / malformed line → fail-open false + `onError` called once with an error whose message and `String(cause)` do not contain the password; `failClosed: true` → rejects `'breach check failed'`; CRLF line endings parsed; lowercase hex in body accepted.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. Body size capped while streaming (read `response.body` chunks, abort past 1 MiB) — not `response.text()` then check. **Step 4:** PASS.
- [ ] **Step 5: Commit** `feat(auth-password): NIST password policy and HIBP k-anonymity breach checker`.

### Task 5: Generators and EFF wordlist

**Files:** Create `src/generate.ts`, `src/eff-wordlist.ts`, `packages/auth-password/NOTICE`; Test `src/generate.spec.ts`; Modify `src/index.ts`, `package.json` `files` (add `NOTICE`).

**Interfaces:** Produces (public) `generatePassword(options?: { length?: number; alphabet?: string }): string`, `generatePassphrase(options?: { words?: number; separator?: string }): string`.

- [ ] **Step 1:** Download `https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt` into the scratchpad (never run it), generate `eff-wordlist.ts` as `export const EFF_LARGE_WORDLIST: readonly string[] = Object.freeze([...])` with a header comment: source URL, "CC BY 3.0 US, Electronic Frontier Foundation". `NOTICE` carries the same attribution.
- [ ] **Step 2: Failing tests** — wordlist: 7776 entries, unique, each `^[a-z-]+$`; `generatePassword()` length 20 from `[A-Za-z0-9]`; `length` 7 and 1025 and 8.5 throw; alphabet `'aab'` deduped (only a/b appear); alphabet `'a'` throws; alphabet `'é🔒'`-style multi-unit (Review Focus 4): output has `length` code points, each one from the alphabet's code points; `generatePassphrase()` 6 words joined by `-`, all from the list; `words` 3 / 65 throw; custom separator `' '`; distribution: 62 000 single-char samples from default alphabet, each symbol count within ±25 % of 1000 (flake probability negligible; document the bound in the test).
- [ ] **Step 3:** FAIL. **Step 4:** Implement with `crypto.randomInt(n)` per index; alphabet split with `Array.from(new Set(Array.from(alphabet)))`. **Step 5:** PASS.
- [ ] **Step 6: Commit** `feat(auth-password): unbiased password and passphrase generators (EFF wordlist)`.

### Task 6: Floor smoke, docs, package checks

**Files:** Create `tests/auth-password-floor/{package.json,test.mjs,test.cjs}`; Modify `.github/workflows/ci.yml` (`runtime-floor`), `packages/auth-password/README.md`, `CLAUDE.md`, root `README.md` (package list, if it has one).

- [ ] **Step 1: Floor smoke** — `tests/auth-password-floor` private package depending on `"@mik3dev/auth-password": "workspace:*"`, script `"test": "node --test test.mjs test.cjs"` (so `pnpm test:compat` runs it on Node 24 too). `test.mjs` (ESM `import`) and `test.cjs` (`require`) with `node:test`: hash → verify true, wrong false, `needsRehash` false, `generatePassphrase()` 6 words. In `runtime-floor`, after the Nest floor steps: `actions/setup-node` `node-version: 24.7.0`, then `node --test test.mjs test.cjs` in that dir.
- [ ] **Step 2:** Run locally: `pnpm build && node --test tests/auth-password-floor/test.mjs tests/auth-password-floor/test.cjs` → pass; `pnpm --filter @mik3dev/auth-password check:package` → publint ok, attw ok, `dist imports: all declared`; `grep -rn argon2Sync packages/auth-password/src` → only in spec files.
- [ ] **Step 3: README** (`packages/auth-password/README.md`): install, Node ≥ 24.7 + `crypto.argon2` stability 1 note; login flow `user ? verify : verifyDummy`, then `needsRehash` → rehash + save, then `issueSession(sub, { amr: ['pwd'] })`; Nest provider snippet (`{ provide: PASSWORD_HASHER, useValue: createPasswordHasher(...) }`, PasswordModule arrives in phase 7); pepper runbook (generate 32 random bytes, add as current, keep old ids until rehashed; adding a pepper over existing users = `allowUnpepperedHashes: true` during migration then remove; removing a pepper id locks out unrehashed users); `maxConcurrency` vs `UV_THREADPOOL_SIZE` sizing; HIBP wiring with `onError` → Nest `Logger.warn`, fail-open default; non-ASCII passwords hashed un-normalized by another lib must be reset; NIST notes (min 15 recommended for password-only, no composition rules); EFF attribution.
- [ ] **Step 4: CLAUDE.md** — "What this is": phase 5 done + package; Architecture: third package bullet (argon2 only in `argon2.ts`, PHC strict parse, stored-hash ceiling, pepper/unpeppered rule, semaphore, fail-open HIBP); Commands: `check:package` for auth-password; Toolchain: Node 22 CI filter and floor smoke.
- [ ] **Step 5:** `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat` green. **Commit** `docs(auth-password): README, CLAUDE.md; ci: Node 24.7.0 floor smoke`.
