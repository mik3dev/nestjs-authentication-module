# Phase 5 design — Passwords (`@mik3dev/auth-password`)

- **Date:** 2026-12-13
- **Status:** Draft, pending approval (builder check done; answers folded in, minor ones marked "my call")
- **Parent spec:** `docs/specs/2026-12-13-revamp-design.md` §5, §9 item 5
- **Branch:** `feat/phase5-passwords` (from `main` 1a06965)

## 1. Intent

Apps using `@mik3dev/nestjs-auth` verify a password themselves, then call `issueSession(sub, { amr: ['pwd'] })`. Today the library gives them nothing for that step, so each app picks its own hash, parameters, comparison and policy, which is where most password breaches start (weak or unsalted hashes, timing leaks, user enumeration, composition rules that push users to weak passwords).

Phase 5 ships a small framework-agnostic package that makes the safe choice the only easy one: Argon2id at OWASP parameters, transparent upgrades, optional pepper, constant-cost "user not found", NIST SP 800-63B policy, and unbiased generators. No user management (parent spec non-goal).

## 2. Goals, non-goals, anti-goals

**Goals**
- New package `packages/auth-password` → `@mik3dev/auth-password`, zero runtime dependencies, no Nest deps.
- `createPasswordHasher(options)` → `{ hash, verify, needsRehash, verifyDummy }`.
- `checkPassword(password, options)` policy check with optional breached-password check (`hibpBreachChecker`).
- `generatePassword(options)` / `generatePassphrase(options)`.

**Non-goals (this phase)**
- Nest integration (`PasswordModule.register/registerAsync`, injectable service): phase 7 (decided). Apps register the hasher as their own provider: `{ provide: PASSWORD_HASHER, useValue: createPasswordHasher(...) }`.
- Node 22 support for this package (decided: option A). No `argon2` npm fallback, no scrypt/bcrypt.
- Importing legacy bcrypt/scrypt hashes (an app migrating keeps its old verify and rehashes on login).
- Pepper encryption at rest (phase 6, envelope encryption). Rate limiting / lockout (app or a later phase).
- Storing anything: the package returns strings; the app stores them.

**Anti-goals** (failure even if it "works")
- Any secret (password, pepper, hash) in an error message or log.
- `verify` that can be made to throw, hang, or take attacker-controlled time on malformed input.
- A timing or error difference between "unknown user" and "wrong password" when the app uses `verifyDummy`.
- A breached-password service outage blocking sign-ups (fail-open default, decided).
- Composition rules (uppercase / digit / symbol) or forced periodic change.

## 3. Constraints

- `engines.node: ">=24.7.0"` for this package (first release with `crypto.argon2`; parent spec said 24.8, corrected). Root and the other packages keep `>=22.12.0`.
- `crypto.argon2` is stability 1 (experimental) in Node docs. Measured on Node 24.24: no ExperimentalWarning, m=19 MiB t=2 p=1 ≈ 26 ms. README states the stability level.
- Same toolchain as `auth-crypto`: tsdown dual ESM/CJS, vitest ≥ 80% coverage, `check:package` (publint + attw + `check-dist-imports.mjs`), MIT, alpha version `1.0.0-alpha.0`.
- Floor check (my call): the `runtime-floor` CI job also installs Node 24.7.0 and runs a small `node --test` smoke (hash / verify / needsRehash, ESM and CJS) against the built `auth-password` dist, so the `>=24.7.0` claim is tested.
- CI matrix runs Node 22, 24, 26: auth-password tests must not run on 22 (filter it out of `pnpm test` there, or skip the suite when `crypto.argon2` is missing — builder's call, but a Node 22 run must not report failure nor silently pretend to have tested it). The Nest part of `runtime-floor` is unchanged.
- Hygiene from parent spec §4.4: `crypto.timingSafeEqual` for every secret comparison, no secrets logged, native `node:crypto` only.

## 4. Approaches

- **Node floor** — A: `auth-password` requires Node ≥ 24.7, native Argon2id only. B: native on 24, optional peer `argon2` (native addon) on 22. **Picked A**: zero deps, one code path, no native build to allow-list against `strictDepBuilds`; Node 22 ends support April 2027.
- **Nest integration** — A: standalone now. B: `PasswordModule` in `nestjs-auth` now. **Picked A now, B in phase 7**: a hasher is three lines of provider; a module would add options, boot validation and compat tests for little gain yet.
- **API shape** (my call) — a factory configured once vs. free functions taking params each call. Factory: params and peppers are validated once at boot and cannot drift between `hash` and `verify` call sites.

## 5. Design

### 5.1 `createPasswordHasher(options?)`

```ts
interface PasswordHasherOptions {
  memoryKiB?: number;    // default 19456 (19 MiB); min 19456
  passes?: number;       // default 2; min 2
  parallelism?: number;  // default 1; min 1
  peppers?: PepperInput[];
  allowUnpepperedHashes?: boolean; // default false (decided); only meaningful with peppers
  maxConcurrency?: number;          // default min(os.availableParallelism(), UV_THREADPOOL_SIZE − 1), ≥ 1 (decided, revised after final review); integer 1–256
  maxStoredMemoryKiB?: number;      // default 262144; 19456–1048576; stored-hash memory ceiling = max(memoryKiB, this)
  maxStoredPasses?: number;         // default 16; 2–64; stored-hash passes ceiling = max(passes, this)
}
interface PepperInput { id: string; secret: Uint8Array; current?: boolean }

interface PasswordHasher {
  hash(password: string): Promise<string>;
  verify(hash: string, password: string): Promise<boolean>;
  needsRehash(hash: string): boolean;
  verifyDummy(password: string): Promise<false>;
}
```

- Options are validated at creation and fail closed with `Error('invalid password hasher options')` (no values echoed): below-minimum params, non-integer params, upper bounds (my call: memory ≤ 1 GiB, passes ≤ 64, parallelism ≤ 16), pepper secret < 32 bytes, duplicate pepper ids, pepper id not matching `^[A-Za-z0-9_-]{1,32}$`, zero or more than one `current` when `peppers` is non-empty (a single pepper is current implicitly).
- `createPasswordHasher` throws a clear `Error('@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)')` when `crypto.argon2` is missing.
- Async only: uses callback `crypto.argon2` (thread pool), never `argon2Sync`, so hashing does not block the event loop.
- Salt: 16 random bytes per hash. Tag: 32 bytes. Algorithm `argon2id`, version `0x13`.

**Password input** (shared by `hash`, `verify`, `verifyDummy`, `checkPassword`)
- Must be a `string`; NFKC-normalized before anything else (NIST 800-63B).
- Hard cap 1024 UTF-8 bytes after normalization (anti-DoS, my call). `hash` throws `Error('invalid password')` above it or for a non-string / empty string; `verify` returns `false` (after the same dummy work, see below) instead of throwing.

**Pepper**
- When a current pepper exists: Argon2 message = `HMAC-SHA-256(pepper.secret, normalizedPassword)` (32 bytes); its id is recorded in the hash string. Without peppers the message is the normalized UTF-8 password.

**Hash string** (PHC format, readable by other argon2 libs when no pepper)
```
$argon2id$v=19$m=19456,t=2,p=1$<salt b64>$<tag b64>            (no pepper)
$argon2id$v=19$m=19456,t=2,p=1,pv=<pepperId>$<salt b64>$<tag b64>
```
Base64 without padding (PHC). Parsing is strict: exact field order, known keys only (`m,t,p` and optional `pv`; PHC `data` / `keyid` are malformed), salt 8–64 bytes, tag 16–64 bytes; anything else is malformed.

**Bounds on params read from a stored hash** (my call, separate from option bounds): floor is Argon2's own minimum (t ≥ 1, p ≥ 1, m ≥ 8·p), so weaker or foreign hashes still verify and `needsRehash` reports them; ceiling is m ≤ max(current memoryKiB, maxStoredMemoryKiB) (default 256 MiB), t ≤ max(current passes, maxStoredPasses) (default 16), p ≤ 16 (options `maxStoredMemoryKiB` / `maxStoredPasses` exist so lowering cost below stored values above the defaults does not lock users out). Above the ceiling = malformed, checked before argon2 runs, so one planted row cannot force a multi-GiB verify.

**Inbound interop** (my call): plain argon2id PHC strings from other libraries (`argon2` npm, CLI) verify when they carry only `m,t,p`. The password is always NFKC-normalized, with no raw-password fallback (it would double the cost and add a timing branch); README notes that a non-ASCII password hashed un-normalized elsewhere will not verify and must be reset.

**`verify(hash, password)`**
- Malformed hash, unknown algorithm/version, or `pv` naming a pepper not configured → `false`, never throws, and runs a dummy hash first so the cost matches a real verify (my call: closes the "malformed / removed pepper is fast" timing gap).
- Recomputes with the params stored in the hash (so old hashes keep verifying after params go up) and compares with `timingSafeEqual`.
- A hash without `pv` while peppers are configured → `false` (after the dummy work) unless `allowUnpepperedHashes: true` (decided). Reason: with database write but no pepper, an attacker could otherwise plant an unpeppered hash for a known password and log in, which defeats the pepper. An app adding a pepper over existing users sets `allowUnpepperedHashes: true` while it migrates (users get rehashed on login via `needsRehash`), then removes it. README documents that runbook.
- `pv` present but no peppers configured → `false`.
- Argon2 resource errors propagate (not `false`): an app must see an out-of-memory, not a silent login failure.

**Concurrency** (decided): every argon2 call (`hash`, `verify`, `verifyDummy`) goes through one internal semaphore per hasher, size `maxConcurrency`. Calls beyond it wait in a FIFO queue (never rejected), so memory is bounded at about `maxConcurrency × m` and a login burst cannot take every libuv thread from DNS / fs. README notes that `UV_THREADPOOL_SIZE` (default 4) also caps real parallelism and how to size both.

**`needsRehash(hash)`** — `true` when: malformed; any of m/t/p below the current options; salt < 16 or tag < 32 bytes; no `pv` but a current pepper exists; `pv` ≠ current pepper id; `pv` present but no peppers configured. Params above current are not a rehash reason (my call: avoids flapping during a rollback).

**`verifyDummy(password)`** — runs a full hash with current params on a fixed internal salt and returns `false`. Intended use: `user ? hasher.verify(user.hash, pw) : hasher.verifyDummy(pw)`.

### 5.2 `checkPassword(password, options?)`

```ts
interface PasswordPolicyOptions {
  minLength?: number;          // default 8 (NIST min; README recommends 15 for password-only accounts)
  maxLength?: number;          // default 64; must be ≥ 64 and ≥ minLength
  forbiddenWords?: string[];   // context words: username, email local part, service name
  breachChecker?: BreachChecker;
}
type PasswordProblem = 'too_short' | 'too_long' | 'contains_forbidden_word' | 'breached';
interface PasswordCheckResult { ok: boolean; problems: PasswordProblem[] }
function checkPassword(password: string, options?: PasswordPolicyOptions): Promise<PasswordCheckResult>;
```

- Length counted in Unicode code points after NFKC. All spaces allowed, no composition rules.
- `forbiddenWords`: case-insensitive substring match, words shorter than 4 code points ignored (my call: avoids rejecting everything for a 2-letter username).
- Breach check runs only if the other checks pass (saves the network call).
- Returns problems; never throws for user input. Invalid options throw at call time.

### 5.3 Breach checker

```ts
interface BreachChecker { isBreached(password: string): Promise<boolean> }
function hibpBreachChecker(options?: {
  timeoutMs?: number;          // default 2000
  failClosed?: boolean;        // default false (fail-open, decided)
  onError?: (error: unknown) => void;  // called on every failure (fail-open or closed); no password in it
  fetch?: typeof fetch;        // injectable for tests
  minCount?: number;           // default 1
}): BreachChecker;
```

- k-anonymity: SHA-1 of the NFKC password, uppercase hex, `GET https://api.pwnedpasswords.com/range/<first 5>` with `Add-Padding: true`, compare the 35-char suffixes with plain string equality (the response is public data, so no constant-time compare needed). Padded entries (count 0) never match.
- Redirects refused, response capped (my call: 1 MiB), non-200 / timeout / parse error = failure.
- Failure with fail-open: `isBreached` returns `false` and calls `onError`. Fail-closed: throws `Error('breach check failed')`, and `checkPassword` propagates it (the app decides how to answer).
- No logger in this package (framework-agnostic): `onError` is how the app logs. README shows wiring it to Nest's `Logger`.

### 5.4 Generators

```ts
function generatePassword(options?: { length?: number; alphabet?: string }): string;
// default length 20, alphabet A-Z a-z 0-9 (62 chars, ≈119 bits); length 8–1024; alphabet ≥ 2 unique code points
function generatePassphrase(options?: { words?: number; separator?: string }): string;
// default 6 words (≈77.5 bits), separator '-'; words 4–64
```

- Every index from `crypto.randomInt(n)` (no modulo bias).
- Wordlist: EFF large wordlist (7776 words, CC BY 3.0 US), shipped as a TS module; attribution in README and a `NOTICE`/third-party section of the package. Verified at build/test time: 7776 unique lowercase entries.
- Tests: distribution property tests (chi-square or per-symbol frequency bounds over many samples), length/word-count bounds, alphabet dedupe, invalid options throw.

### 5.5 Package layout (builder's call beyond this)

`packages/auth-password/src/`: `hasher.ts`, `phc.ts` (parse/format), `pepper.ts`, `normalize.ts`, `policy.ts`, `hibp.ts`, `generate.ts`, `eff-wordlist.ts`, `index.ts`. Exports exactly the functions and types above.

## 6. Tests that pin the security properties

- Round trip; wrong password false; hash differs per call (salt).
- Known-answer test against an RFC 9106 / reference argon2id vector (raw `crypto.argon2` wiring) and a PHC string produced by the reference `argon2` CLI or another lib, verified without pepper.
- Params raise: old hash verifies, `needsRehash` true. Pepper rotation: old `pv` verifies while configured, `needsRehash` true; removed pepper → false.
- Malformed hash table (extra field, reordered, bad base64, out-of-range ints, huge m) → false, no throw; huge `m` must not allocate (parsed bounds checked before argon2 runs).
- `verifyDummy` and malformed-hash `verify` run argon2 once (spy/counter, not wall-clock).
- Unpeppered hash with peppers configured: false by default, true with `allowUnpepperedHashes`, `needsRehash` true in both.
- Semaphore: with `maxConcurrency: 2`, five parallel calls never have more than 2 argon2 calls in flight (counter on an injected/spied argon2), all five resolve in FIFO order; a failing call releases its slot.
- Stored-hash bounds: m above the ceiling → false with argon2 never called.
- NFKC: composed and decomposed forms verify against each other.
- HIBP: fake fetch for hit, miss, padded zero-count, timeout, 500, redirect, oversized body; fail-open vs fail-closed; `onError` called without the password.
- Options validation: each bound, error message contains no secret.

## 7. Docs and parent-spec updates

- `packages/auth-password/README.md`: usage, login flow with `verifyDummy` + `needsRehash` + `issueSession(..., { amr: ['pwd'] })`, Nest provider snippet, pepper rotation runbook, HIBP wiring, Node ≥ 24.7 and experimental-API note.
- Parent spec: §5 Node 24.7 (not 24.8), pepper source = `peppers` option (not the signing `KeyStore`), Node floor for this package; §9 phase 7 adds `PasswordModule`.
- `CLAUDE.md`: package entry, commands, the Node 22 CI note.

## 8. Left to the builder

File split inside `src/`, how the Node 22 CI job excludes the package, the exact KAT vectors, test helpers, README wording.
