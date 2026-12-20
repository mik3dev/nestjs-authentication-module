# Phase 7a: EnvelopeModule and PasswordModule Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Nest-native `EnvelopeModule` (`@mik3dev/nestjs-auth/envelope`) and `PasswordModule` + `PasswordService` (`@mik3dev/nestjs-auth/password`) that compose with `AuthenticationModule.registerAsync` to open sealed secrets at boot.

**Architecture:** Two new subpath entries in `packages/nestjs-auth`, each the only importer of its optional peer (`@mik3dev/auth-envelope`, `@mik3dev/auth-password`). Modules follow the existing pattern: `global: true`, single registration per app, `registerAsync` resolves options once. The root entry and its Node 22.12.0 floor are untouched.

**Tech Stack:** NestJS 11/12, TypeScript 6, tsdown multi-entry (ESM + CJS), Vitest + unplugin-swc, pnpm workspace, `node --test` compat apps.

**Spec:** `docs/superpowers/specs/2026-12-20-phase7a-nest-modules-design.md` (binding; §7 holds the builder-check calls).

## Global Constraints

- Branch `feat/phase7a-nest-modules`. Never push. Conventional commits ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Pre-commit hook runs on Node 24 (`source ~/.nvm/nvm.sh && nvm use 24` first).
- Peers stay `^11.0.0 || ^12.0.0`; code works on Nest 11 (CJS) and Nest 12 (ESM).
- Root entry `@mik3dev/nestjs-auth`: same runtime deps (`@mik3dev/auth-crypto` + Nest peers), `engines >=22.12.0`, imports neither `@mik3dev/auth-envelope` nor `@mik3dev/auth-password`, even via shared chunks.
- `@mik3dev/auth-envelope` / `@mik3dev/auth-password`: `peerDependencies` `workspace:^`, `peerDependenciesMeta.<name>.optional: true`, `devDependencies` `workspace:*`; tsdown `neverBundle`; tsconfig `paths` + Vitest alias to their `src/index.ts`.
- Both modules `global: true`, register once per app (reuse `assertSingleRegistration`), `registerAsync({ imports?, inject?, useFactory })` like `AuthModuleAsyncOptions`; no `useClass` / `useExisting`.
- Option errors: constant messages, no values; unknown top-level keys rejected (own string and symbol keys, even `undefined`-valued); own properties only.
- No new DI provider holds opened plaintext or the PasswordModule's resolved options. No logging added.
- `import type` for types in decorated signatures (TS1272). Coverage >= 80% on every metric on every CI Node.
- Never print or commit key material; test keys and KEKs are generated at runtime.

## Review Focus

1. Root entry imported with the two peers **not installed** (Node 22.12.0 floor compat apps): must load and work. Pinned by Task 5's CI wiring of the existing compat apps (peers absent there).
2. `registerAsync` factory that throws or returns a non-object: boot fails with the module's constant message (non-object) or the factory's own error (thrown), never a partial module. Tests in Tasks 2 and 3.
3. `AuthenticationModule.registerAsync({ inject: [ENVELOPE] })` with `EnvelopeModule` **not** registered: boot fails with Nest's unresolved-dependency error (no silent undefined). Test in Task 4.
4. Two apps in one process, each with its own `EnvelopeModule` / `PasswordModule`: no cross-talk, single-registration check is per app. Test in Tasks 2 and 3.
5. A sealed value opened with the wrong context in the issuer factory: boot fails with `EnvelopeError('envelope open failed')`, nothing printed. Test in Task 4.

---

### Task 1: dist-import check per entry

**Files:**
- Modify: `scripts/check-dist-imports.mjs`
- Create: `scripts/check-dist-imports.test.mjs`
- Modify: root `package.json` (script `test:scripts`: `node --test scripts/`), `.github/workflows/ci.yml` (run it in the Node 24 job)

**Interfaces:**
- Produces: `node scripts/check-dist-imports.mjs <pkgDir>` checks every `dist/*.mjs` / `dist/*.cjs` entry listed in the package `exports` map, following relative imports (shared chunks). An optional peer may be imported statically only from the entry that owns it (map in the script: `envelope` → `@mik3dev/auth-envelope`, `password` → `@mik3dev/auth-password`); anywhere else only as dynamic `import()`. Prints `dist imports: all declared` on success, exit 1 with offenders otherwise.

- [ ] **Step 1: Write failing tests** in `scripts/check-dist-imports.test.mjs` (`node:test`, temp dirs with a fake `package.json` + `dist/`):
  - `index` entry statically importing `@mik3dev/auth-envelope` → exit 1, message names the file.
  - `envelope` entry statically importing `@mik3dev/auth-envelope` → exit 0.
  - `password` entry importing `@mik3dev/auth-envelope` statically → exit 1.
  - `index` importing `./chunk-x.mjs` which statically imports `@mik3dev/auth-password` → exit 1 (shared chunk).
  - existing behaviour kept: undeclared bare import → exit 1; optional peer via `import()` from `index` → exit 0 (superseded: an owned peer (`@mik3dev/auth-envelope`, `@mik3dev/auth-password`) is forbidden outside its owning entry even as a dynamic `import()`, with the owner map in the package's `x-dist-import-owners`; only other optional peers such as `@nestjs/websockets` stay dynamic-only); template-literal specifier → exit 1.
- [ ] **Step 2:** `node --test scripts/` → FAIL (new cases).
- [ ] **Step 3:** Implement: read entries from `exports` (each `import.default` / `require.default`), walk relative specifiers per entry, apply the owner map. Keep the existing regexes.
- [ ] **Step 4:** `node --test scripts/` → PASS; `pnpm --filter @mik3dev/auth-crypto check:package` and the other three still print `dist imports: all declared` (after `pnpm build`).
- [ ] **Step 5:** Commit `ci: per-entry dist import check with shared-chunk walk`.

### Task 2: EnvelopeModule (`@mik3dev/nestjs-auth/envelope`)

**Files:**
- Create: `packages/nestjs-auth/src/envelope/index.ts`, `envelope.module.ts`, `envelope.module.spec.ts`, `tokens.ts`
- Modify: `packages/nestjs-auth/package.json` (exports `./envelope`, peers, devDeps), `tsdown.config.mjs` (entries `index`, `envelope`; `neverBundle` peers), `tsconfig.json` (`paths`), `vitest.config.ts` (alias; coverage exclude of `src/envelope/**` below Node 24.7.0), `src/__fixtures__/` (an `envelopeSupported()` probe mirroring `ml-dsa.ts`)

**Interfaces:**
- Consumes: `createEnvelope`, `Envelope`, `EnvelopeOptions` from `@mik3dev/auth-envelope`; `assertSingleRegistration` from `../single-registration`.
- Produces (exported from the subpath): `EnvelopeModule.register(options: EnvelopeOptions): DynamicModule`, `EnvelopeModule.registerAsync(opts: EnvelopeModuleAsyncOptions): DynamicModule`, `ENVELOPE: unique symbol` (provider = frozen `Envelope`), `InjectEnvelope(): ParameterDecorator & PropertyDecorator` (= `Inject(ENVELOPE)`), types `EnvelopeModuleAsyncOptions` and re-exported `Envelope`, `EnvelopeOptions`, `KekInput`.

- [ ] **Step 1: Write failing tests** (`describe.skipIf(!envelopeSupported())`), keys via `generateKek` at runtime:
  - `register` → `app.get(ENVELOPE)` seals and opens a round trip.
  - `registerAsync` with `inject` of a config provider; the factory runs exactly once.
  - `registerAsync` factory returning `null` / a non-object → `app.init()` rejects with `invalid envelope options`; a throwing factory → rejects with the factory's error.
  - invalid KEKs → `invalid envelope options` at compile / init, message contains no key bytes.
  - registered twice in one app → init throws `EnvelopeModule is registered more than once in this application; register it once (it is global)`.
  - two apps in one process each with its own `EnvelopeModule` → each opens only its own values.
  - `@InjectEnvelope()` in a consumer service resolves the same instance as `app.get(ENVELOPE)`.
- [ ] **Step 2:** `npx vitest run envelope.module` → FAIL (module missing).
- [ ] **Step 3:** Implement the module (one options provider used only by the `ENVELOPE` factory, no options provider exported), the packaging changes, and the subpath index.
- [ ] **Step 4:** Tests PASS; `pnpm --filter @mik3dev/nestjs-auth build && pnpm --filter @mik3dev/nestjs-auth check:package` → `No problems found` + `dist imports: all declared`.
- [ ] **Step 5:** Commit `feat(nestjs-auth): EnvelopeModule on the /envelope subpath`.

### Task 3: PasswordModule and PasswordService (`@mik3dev/nestjs-auth/password`)

**Files:**
- Create: `packages/nestjs-auth/src/password/index.ts`, `password.module.ts`, `password.service.ts`, `password.module.spec.ts`, `password.service.spec.ts`, `options.ts`
- Modify: `packages/nestjs-auth/package.json` (exports `./password`, peer, devDep), `tsdown.config.mjs` (entry `password`), `tsconfig.json`, `vitest.config.ts` (alias; coverage exclude of `src/password/**` below Node 24.7.0), `src/__fixtures__/` (`argon2Supported()` probe)

**Interfaces:**
- Consumes: `createPasswordHasher`, `checkPassword`, `hibpBreachChecker`, `generatePassword`, `generatePassphrase` and their option/result types from `@mik3dev/auth-password`.
- Produces: `PasswordModule.register(options: PasswordModuleOptions)`, `PasswordModule.registerAsync(opts: PasswordModuleAsyncOptions)`; `PasswordModuleOptions = { hasher?: PasswordHasherOptions; policy?: Omit<PasswordPolicyOptions, 'breachChecker'>; breachCheck?: false | HibpOptions }`; class `PasswordService` (injectable by class) with `hash(password): Promise<string>`, `verify(hash, password): Promise<boolean>`, `needsRehash(hash): boolean`, `verifyDummy(password): Promise<false>`, `check(password): Promise<PasswordCheckResult>`, `verifyAndRehash(hash, password): Promise<{ ok: false } | { ok: true; newHash?: string }>`, `generatePassword(opts?)`, `generatePassphrase(opts?)`.
- Option errors: `Error('invalid password module options')` for a non-object or unknown/inherited top-level key; nested options are validated by the auth-password factories (their constant messages).

- [ ] **Step 1: Write failing tests** (`describe.skipIf(!argon2Supported())`; low-cost hasher params `memoryKiB: 19456, passes: 2` are the minimum, fine for tests):
  - `hash` then `verify` true; wrong password false.
  - `verifyAndRehash`: mismatch → `{ ok: false }`; match with current params → `{ ok: true }` (no `newHash`); match on a hash made with weaker-than-current params (hasher A `passes: 2`, module `passes: 3`) → `{ ok: true, newHash }` and `newHash` verifies.
  - `check`: too short → problems include `'too_short'` (use the real `PasswordProblem` names from auth-password); `breachCheck` omitted → no network (inject a `fetch` spy through `breachCheck: { fetch }` in a separate case and assert it is called only when `breachCheck` is set).
  - pepper via `registerAsync` + `inject: [ENVELOPE]` (EnvelopeModule registered): sealed 32-byte pepper opened in the factory, hash records `pv=<id>`, the opened buffer is zeroed after the factory (assert `every(b => b === 0)` on the buffer the test kept a reference to).
  - unknown top-level key / `Object.prototype` polluted key (cleaned in `finally`) → `invalid password module options` / pollution ignored.
  - no provider in the container exposes the resolved options (iterate the module's providers; none returns an object with `hasher`).
  - registered twice → single-registration error; two apps → independent.
  - non-object / throwing `registerAsync` factory (Review Focus 2).
- [ ] **Step 2:** `npx vitest run password` → FAIL.
- [ ] **Step 3:** Implement. The `registerAsync` provider factory resolves options and builds the service in one factory (options never a separate provider).
- [ ] **Step 4:** Tests PASS; build + `check:package` as in Task 2.
- [ ] **Step 5:** Commit `feat(nestjs-auth): PasswordModule and PasswordService on the /password subpath`.

### Task 4: Integration spec: sealed signing key and pepper

**Files:**
- Create: `packages/nestjs-auth/src/modules.integration.spec.ts`

**Interfaces:**
- Consumes: Tasks 2 and 3 exports; `AuthenticationModule`, `AuthenticationService` (root); runtime-generated Ed25519 PEM (`__fixtures__/keys.ts`) and KEKs.

- [ ] **Step 1: Write failing tests** (`describe.skipIf(!envelopeSupported() || !argon2Supported())`):
  - One app: `EnvelopeModule.register({ keks })` + `PasswordModule.registerAsync({ inject: [ENVELOPE], ... })` with a sealed pepper + `AuthenticationModule.registerAsync({ inject: [ENVELOPE], ... })` opening a sealed Ed25519 PEM (context `signing-key:main`). A controller: `POST /login` hashes-then-verifies with `PasswordService` and calls `issueSession`; a guarded `GET /me` returns `@CurrentUser()`. supertest: login 201 with tokens, `/me` 200 with the bearer token, 401 without.
  - Review Focus 3: `inject: [ENVELOPE]` without `EnvelopeModule` → `compile()` / `init()` rejects (Nest unresolved dependency).
  - Review Focus 5: sealed key opened with context `signing-key:other` → init rejects with `EnvelopeError` message `envelope open failed`; spy on `console.error` / Nest logger shows no PEM fragment (`-----BEGIN`).
- [ ] **Step 2:** `npx vitest run modules.integration` → FAIL (until wiring is right; if it passes at once, note it and confirm each assertion can fail by breaking the context).
- [ ] **Step 3:** Fix anything the integration surfaces (expected: none).
- [ ] **Step 4:** Full package suite on Node 24 and on Node 22.12.0 (`nvm exec 22.12.0 npx vitest run --coverage` in `packages/nestjs-auth`): both PASS with thresholds met (subpath specs skipped and excluded on 22).
- [ ] **Step 5:** Commit `test(nestjs-auth): sealed signing key and pepper through the Nest modules`.

### Task 5: Compat apps, CI and docs

**Files:**
- Create: `tests/compat-modules-nest11/{package.json,test.cjs}`, `tests/compat-modules-nest12/{package.json,test.mjs}`, `tests/fixtures/modules.cjs`
- Modify: `.github/workflows/ci.yml`, `packages/nestjs-auth/README.md`, root `README.md`, `CLAUDE.md`

**Interfaces:**
- Consumes: built dist of all four packages (injected deps like the existing compat apps).

- [ ] **Step 1: Write the compat apps** (shared `tests/fixtures/modules.cjs` builds the app from passed-in Nest + lib namespaces, like `fixtures/app.cjs`): each resolves `@mik3dev/nestjs-auth/envelope` and `/password` to the right format (`.cjs` / `.mjs`), asserts the same `@nestjs/core` instance as the consumer, boots EnvelopeModule + PasswordModule + issuer with a sealed key and pepper, logs in and calls a guarded route.
- [ ] **Step 2:** `pnpm build && pnpm test:compat` on Node 24 → the new apps PASS; existing compat apps unchanged and still have **no** `@mik3dev/auth-envelope` / `@mik3dev/auth-password` in their dependencies (Review Focus 1).
- [ ] **Step 3: CI** — Node 22 job: exclude `compat-modules-nest11` / `compat-modules-nest12` from the `tests/*` run (extend the existing filter + echo). `runtime-floor`: run both new apps on Node 24.7.0 after the existing floor smokes; the 22.12.0 compat steps (root entry, peers absent) stay.
- [ ] **Step 4: Docs** — nestjs-auth README: `EnvelopeModule` and `PasswordModule` sections (install the optional peer, Node >= 24.7.0 with OpenSSL >= 3.5 for the subpaths, `registerAsync` + `inject: [ENVELOPE]` examples for the issuer key and the pepper, `verifyAndRehash` login pattern with `verifyDummy` for unknown users, the issuer keeps its private key in memory and a JS string cannot be zeroed). Root README package/subpath mention. CLAUDE.md: subpaths, optional peers, per-entry dist check, compat-modules apps, phase 7a done.
- [ ] **Step 5: Verify** on Node 24: `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat`, `check:package` ×4, `node --test scripts/`, `pnpm audit --prod --audit-level high`; Node 22.12.0: `pnpm -r --filter "./packages/*" --filter "!@mik3dev/auth-password" --filter "!@mik3dev/auth-envelope" test` and the root compat apps; Node 24.7.0: the two compat-modules apps.
- [ ] **Step 6:** Commit `test: compat apps for the Nest modules on Nest 11 and 12` and `docs: EnvelopeModule and PasswordModule`.
