# Phase 1 — Foundations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the single-package npm repo into a pnpm monorepo publishing `@mik3dev/nestjs-auth` as a dual ESM/CJS build that works on Nest 11 and Nest 12, with CI — without changing runtime behaviour.

**Architecture:** Existing `src/` moves (via `git mv`, keeping history) into `packages/nestjs-auth/`. Build with tsdown (ESM + CJS + types), tests with Vitest + SWC (decorator metadata), lint with ESLint 10. Two private compat packages consume the built output — one CommonJS app on Nest 11, one ESM app on Nest 12 — and prove the peer range and both module formats end to end.

**Tech Stack:** pnpm (latest), Node 24 (dev), TypeScript 6.0, tsdown 0.23, Vitest 5 + unplugin-swc 2, ESLint 10 + typescript-eslint 8, publint, @arethetypeswrong/cli, GitHub Actions.

**Spec:** `docs/specs/2026-12-13-revamp-design.md` (§2 Decisions, §8 Supply chain, §9 phase 1)

## Global Constraints

- Package name: `@mik3dev/nestjs-auth`. Version: `1.0.0-alpha.0`. License: MIT.
- Peer deps: `@nestjs/common`, `@nestjs/core`, `@nestjs/jwt`, `@nestjs/passport`: `^11.0.0 || ^12.0.0`; `passport ^0.7.0`; `passport-jwt ^4.0.1`; `jwks-rsa ^3.2.0`; `rxjs ^7.8.0`.
- `engines.node`: `>=22.12.0`. `.nvmrc`: `24`. CI matrix: Node 22, 24, 26.
- Output: dual ESM + CJS, `exports` map with separate `types` per condition.
- **No behaviour change.** Public API names (`AuthenticationModule.register`, `AuthenticationClientModule`, `JwtAuthGuard`, `GetUser`, …) stay identical. `node-jose` stays until phase 2. All 22 existing tests keep passing.
- pnpm hardening in `pnpm-workspace.yaml`: `minimumReleaseAge: 10080`, `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, `strictDepBuilds: true` + explicit build allow-list.
- Never push to `main`; work on branch `chore/phase1-foundations`, PR at the end.
- GitHub Actions pinned by full commit SHA; workflow `permissions: contents: read`.

## Review Focus

1. A **CommonJS Nest 11 app** `require`s the package and DI still resolves (decorator metadata survives the bundler) → compat-nest11 test, Task 5.
2. An **ESM Nest 12 app** `import`s the package and gets the same behaviour → compat-nest12 test, Task 5.
3. **Types resolve** for consumers using `moduleResolution` `node16`, `nodenext` and `bundler` → `attw --pack` in Task 4.
4. **Published tarball** contains only `dist/`, `README.md`, `LICENSE`, `package.json` (no `src`, specs, examples) → tarball check in Task 4.
5. **Node 22.12 floor**: install, build and both compat tests pass on Node 22 → CI matrix, Task 6.

---

## File Structure

```
package.json                    root, private, workspace scripts, packageManager pin
pnpm-workspace.yaml             packages list + supply-chain settings
.nvmrc                          24
tsconfig.base.json              shared compiler options
eslint.config.mjs               flat config, whole repo
.prettierrc                     (kept)
.husky/pre-commit               pnpm-based
LICENSE                         MIT
README.md                       repo overview (points to package README)
packages/nestjs-auth/
  package.json                  name, exports, peers, engines, files
  tsconfig.json                 extends base
  tsdown.config.ts              ESM + CJS + dts
  vitest.config.ts              swc plugin, coverage
  README.md                     package docs (moved from root README)
  src/**                        moved from ./src (examples/ removed)
tests/compat-nest11/            private, CJS consumer, Nest 11
  package.json, test.cjs
tests/compat-nest12/            private, ESM consumer, Nest 12
  package.json, test.mjs
.github/workflows/ci.yml        PR + main CI
```

Deleted: `package-lock.json`, `jest.config.js`, root `tsconfig.json`, `src/examples/`, `.github/workflows/publish.yaml` (publishing returns in phase 7 with Trusted Publishing).

---

### Task 1: pnpm workspace + move package

**Files:**
- Create: `pnpm-workspace.yaml`, `.nvmrc`, `tsconfig.base.json`, `packages/nestjs-auth/package.json`, `packages/nestjs-auth/tsconfig.json`
- Modify: `package.json` (becomes root), `.gitignore` (add `coverage/`, `*.tgz`)
- Move: `src/` → `packages/nestjs-auth/src/` (`git mv`)
- Delete: `package-lock.json`, root `tsconfig.json`, `src/examples/`

**Interfaces:**
- Produces: root scripts `build`, `test`, `lint`, `typecheck` running `pnpm -r <script>`; package scripts of same names used by later tasks.

- [ ] **Step 1: Switch Node and pnpm**

Run: `nvm install 24 && nvm use 24 && corepack disable; npm i -g pnpm@latest && pnpm -v`
Expected: Node `v24.x`, pnpm version printed. Write `24` to `.nvmrc`.

- [ ] **Step 2: Create workspace**

`pnpm-workspace.yaml`: `packages: [packages/*, tests/*]` plus the four hardening settings from Global Constraints. Root `package.json`: `"private": true`, `"packageManager": "pnpm@<version from step 1>"`, `engines.node >=22.12.0`, scripts `build|test|lint|typecheck` = `pnpm -r --if-present <name>`, `prepare: husky`; devDeps `typescript ^6.0.3`, `@types/node ^24`, `husky`, `prettier`.

- [ ] **Step 3: Move code**

`git mv src packages/nestjs-auth/src`; `git rm -r packages/nestjs-auth/src/examples package-lock.json tsconfig.json`.

- [ ] **Step 4: Package manifest + tsconfig**

`packages/nestjs-auth/package.json`: name/version/license per Global Constraints, `"type": "module"`, `"sideEffects": false`, repository with `"directory": "packages/nestjs-auth"`, `peerDependencies` per Global Constraints, `dependencies: { "node-jose": "^2.2.0" }`, devDependencies = Nest 12 latest for every peer + `@types/passport-jwt`, `@types/node-jose`, `reflect-metadata`. Script `typecheck: tsc --noEmit`.

`tsconfig.base.json`: `target ES2022`, `module preserve`, `moduleResolution bundler`, `strict`, `experimentalDecorators`, `emitDecoratorMetadata`, `skipLibCheck`, `isolatedModules`, `verbatimModuleSyntax: false`, `types: ["node"]` (TS 6 no longer includes all `@types` by default). Package tsconfig extends it, `rootDir: src`, `include: ["src"]`.

- [ ] **Step 5: Install**

Run: `pnpm install`
Expected: success. If `strictDepBuilds` rejects a package, add only that package to the build allow-list key for the pinned pnpm version (check `pnpm help config`), and only if its build script is required (native binaries: `@swc/core`, `esbuild`).

- [ ] **Step 6: Typecheck**

Run: `pnpm typecheck`
Expected: exits 0. Fix only type errors caused by the Nest 12 / TS 6 upgrade; no logic changes.

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "chore: convert to pnpm monorepo and move package to packages/nestjs-auth"
```

---

### Task 2: Vitest migration

**Files:**
- Create: `packages/nestjs-auth/vitest.config.ts`
- Modify: all 7 `packages/nestjs-auth/src/**/*.spec.ts`
- Delete: `jest.config.js`; remove `jest`, `ts-jest`, `@types/jest`, `ts-node` devDeps

**Interfaces:**
- Consumes: package from Task 1.
- Produces: `pnpm --filter @mik3dev/nestjs-auth test` (vitest run --coverage).

- [ ] **Step 1: Run existing suite under Vitest to see it fail**

Add devDeps `vitest ^5`, `@vitest/coverage-v8 ^5`, `unplugin-swc ^2`, `@swc/core`. Script `test: vitest run --coverage`. Run: `pnpm --filter @mik3dev/nestjs-auth test`
Expected: FAIL (`jest is not defined`).

- [ ] **Step 2: Config**

`vitest.config.ts`: `plugins: [swc.vite({ module: { type: 'es6' } })]` (SWC emits decorator metadata, esbuild does not), `test.globals: false`, `test.environment: 'node'`, coverage provider `v8`, `include: ['src/**/*.ts']`, `exclude: ['src/**/*.spec.ts', 'src/**/index.ts']`, thresholds `{ lines: 65, branches: 50, functions: 70, statements: 65 }` (current baseline; raised to 80 in phase 7).

- [ ] **Step 3: Convert specs**

Mechanical: `import { describe, it, expect, vi, beforeEach } from 'vitest'`; `jest.fn` → `vi.fn`, `jest.spyOn` → `vi.spyOn`, `jest.mock` → `vi.mock`. Do not change assertions.

- [ ] **Step 4: Run**

Run: `pnpm --filter @mik3dev/nestjs-auth test`
Expected: 22 tests pass, thresholds met.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "test: migrate from jest to vitest with swc"
```

---

### Task 3: ESLint 10, Prettier, Husky

**Files:**
- Modify: `eslint.config.mjs`, `.husky/pre-commit`, root `package.json`

**Interfaces:**
- Produces: `pnpm lint` (no `--fix` in CI), `pnpm format`.

- [ ] **Step 1: Upgrade**

Root devDeps: `eslint ^10`, `@eslint/js ^10`, `typescript-eslint ^8.75` (supports TS `<6.1`), `globals`. Drop `@eslint/json`, `@eslint/markdown`. Config: `js.configs.recommended`, `tseslint.configs.recommendedTypeChecked` with `parserOptions.projectService: true`, ignores `**/dist`, `**/coverage`, `tests/**` (plain JS smoke tests). Package script `lint: eslint src`.

- [ ] **Step 2: Run**

Run: `pnpm lint`
Expected: exits 0. New rule findings: fix if mechanical and behaviour-preserving; otherwise disable that rule with a `// TODO(phase2)` comment naming the file to be rewritten there.

- [ ] **Step 3: Hook**

`.husky/pre-commit`: `pnpm lint && pnpm typecheck && pnpm test`.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "chore: upgrade to eslint 10 and pnpm-based git hooks"
```

---

### Task 4: Dual build, package metadata, MIT, rename docs

**Files:**
- Create: `packages/nestjs-auth/tsdown.config.ts`, `LICENSE`, `packages/nestjs-auth/README.md` (moved root README, renamed)
- Modify: `packages/nestjs-auth/package.json`, root `README.md` (short overview + link)

**Interfaces:**
- Produces: `dist/index.js` (ESM), `dist/index.cjs` (CJS), `dist/index.d.ts`, `dist/index.d.cts`. Script `build`, `check:package`.

- [ ] **Step 1: Build config**

`tsdown.config.ts`: `entry: ['src/index.ts']`, `format: ['esm', 'cjs']`, `dts: true`, `platform: 'node'`, `target: 'node22'`, `sourcemap: true`, `clean: true`, all deps and peers external (tsdown default). Script `build: tsdown`.

- [ ] **Step 2: Exports**

```json
"main": "./dist/index.cjs",
"module": "./dist/index.js",
"types": "./dist/index.d.cts",
"exports": {
  ".": {
    "import": { "types": "./dist/index.d.ts", "default": "./dist/index.js" },
    "require": { "types": "./dist/index.d.cts", "default": "./dist/index.cjs" }
  },
  "./package.json": "./package.json"
},
"files": ["dist"],
"engines": { "node": ">=22.12.0" },
"publishConfig": { "access": "public", "provenance": true }
```

- [ ] **Step 3: Build and check metadata survived**

Run: `pnpm --filter @mik3dev/nestjs-auth build && grep -c "design:paramtypes" packages/nestjs-auth/dist/index.js packages/nestjs-auth/dist/index.cjs`
Expected: non-zero count in both files. If zero: tsdown's transformer dropped metadata — configure its decorator option (`experimentalDecorators`/`emitDecoratorMetadata` in the oxc transform settings); if unsupported in the pinned tsdown, fall back to two `tsc` builds (`dist/esm`, `dist/cjs` with a `{"type":"commonjs"}` stub) and update `exports` paths accordingly.

- [ ] **Step 4: Package checks**

Add devDeps `publint`, `@arethetypeswrong/cli`. Script `check:package: publint && attw --pack . --profile node16`.
Run: `pnpm --filter @mik3dev/nestjs-auth check:package`
Expected: publint no errors; attw all green for `node10`, `node16-cjs`, `node16-esm`, `bundler`.

- [ ] **Step 5: Tarball contents**

Run: `cd packages/nestjs-auth && pnpm pack && tar -tzf mik3dev-nestjs-auth-1.0.0-alpha.0.tgz | sort; rm *.tgz`
Expected: only `package/package.json`, `package/README.md`, `package/LICENSE`, `package/dist/**`. Copy root `LICENSE` into the package dir at build time via `files` + a `prepack` script `cp ../../LICENSE .`, and gitignore `packages/*/LICENSE`.

- [ ] **Step 6: License + docs**

`LICENSE`: MIT, `Copyright (c) 2025-2026 mik3dev`. Package README: replace every `nestjs-authentication-module` with `@mik3dev/nestjs-auth`, install line `pnpm add @mik3dev/nestjs-auth` (+ npm equivalent), add "Status: alpha — API will change before 1.0" note and a "Migrating from nestjs-authentication-module" section: change the import path only. Root README: two-paragraph overview, link to package README and spec.

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "build: dual esm/cjs build with tsdown and rename to @mik3dev/nestjs-auth"
```

---

### Task 5: Compat smoke tests (Nest 11 CJS, Nest 12 ESM)

**Files:**
- Create: `tests/compat-nest11/package.json`, `tests/compat-nest11/test.cjs`, `tests/compat-nest12/package.json`, `tests/compat-nest12/test.mjs`, `tests/fixtures/keys.cjs` (generates RSA key pair at runtime with `crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })` — never commit keys)

**Interfaces:**
- Consumes: built package (`"@mik3dev/nestjs-auth": "workspace:*"`), API unchanged from 0.1.x: `AuthenticationModule.register(options)`, `AuthenticationService.signAccessToken(payload)`, `JwtAuthGuard`, `GetUser`, `GET /.well-known/jwks.json`.
- Produces: root script `test:compat` = `pnpm --filter "./tests/*" test`.

Each package: `"private": true`; compat-nest11 `"type": "commonjs"` with `@nestjs/common|core|jwt|passport|platform-express ^11`; compat-nest12 `"type": "module"` with the same at `^12`; plus `passport`, `passport-jwt`, `jwks-rsa`, `rxjs`, `reflect-metadata`, `supertest`. Script `test: node --test test.cjs` / `test.mjs`.

- [ ] **Step 1: Write the smoke test (same cases in both files, `require` vs `import`)**

Build an app with `AuthenticationModule.register({ privateKey, publicKey, issuer: 'compat', audience: 'compat', accessTokenExpiresIn: '5m', refreshTokenExpiresIn: '1d' })` and a controller `GET /me` with `@UseGuards(JwtAuthGuard)` returning `@GetUser()`. Controllers written without TS: use `Reflect.decorate` / applying decorator functions manually and `Inject` explicitly.

```js
test('protected route rejects missing token', async () => {
  await request(server).get('/me').expect(401);
});
test('signed access token is accepted and user is injected', async () => {
  const token = await app.get(AuthenticationService).signAccessToken({ sub: 'u1' });
  const res = await request(server).get('/me').set('Authorization', `Bearer ${token}`).expect(200);
  assert.equal(res.body.sub, 'u1');
});
test('jwks endpoint exposes one RS256 key', async () => {
  const res = await request(server).get('/.well-known/jwks.json').expect(200);
  assert.equal(res.body.keys.length, 1);
  assert.equal(res.body.keys[0].alg, 'RS256');
  assert.ok(res.body.keys[0].n.length > 100);
});
test('resolved entry matches module format', () => {
  // nest11: require.resolve('@mik3dev/nestjs-auth') ends with 'index.cjs'
  // nest12: import.meta.resolve('@mik3dev/nestjs-auth') ends with 'index.js'
});
```

- [ ] **Step 2: Run before build to see it fail**

Run: `rm -rf packages/nestjs-auth/dist && pnpm install && pnpm test:compat`
Expected: FAIL (cannot find module / missing dist).

- [ ] **Step 3: Run after build**

Run: `pnpm build && pnpm test:compat`
Expected: 4 tests pass in each package; `pnpm install` printed no peer-dependency warnings for either Nest major.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "test: add nest 11 cjs and nest 12 esm compat smoke tests"
```

---

### Task 6: CI workflow

**Files:**
- Create: `.github/workflows/ci.yml`
- Delete: `.github/workflows/publish.yaml`

**Interfaces:**
- Consumes: root scripts `lint`, `typecheck`, `test`, `build`, `test:compat`, package script `check:package`.

- [ ] **Step 1: Workflow**

Triggers: `pull_request`, `push` to `main`. `permissions: contents: read`. `concurrency` per ref with cancel-in-progress. Job `ci`, `strategy.matrix.node: [22, 24, 26]`, `fail-fast: false`. Steps: `actions/checkout`, `pnpm/action-setup` (version from `packageManager`), `actions/setup-node` with `node-version: ${{ matrix.node }}`, `cache: pnpm`; then `pnpm install --frozen-lockfile`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm build`, `pnpm --filter @mik3dev/nestjs-auth check:package`, `pnpm test:compat`. Separate job `audit` (Node 24): `pnpm audit --prod --audit-level high` with `continue-on-error: true` until phase 2 removes `node-jose` (comment says so). Pin every action to a full SHA with the version tag as trailing comment.

- [ ] **Step 2: Validate locally**

Run: `pnpm dlx actionlint .github/workflows/ci.yml` (or `docker run rhysd/actionlint`)
Expected: no findings.

- [ ] **Step 3: Full local run on floor version**

Run: `nvm use 22 && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat; nvm use 24`
Expected: all pass on Node 22.

- [ ] **Step 4: Commit, push branch, open PR**

```bash
git add -A
git commit -m "ci: add pr workflow with node 22/24/26 matrix and remove legacy publish"
git push -u origin chore/phase1-foundations
gh pr create --base main --title "chore: phase 1 foundations (pnpm monorepo, dual build, CI)" --body-file <summary + test plan>
```

Expected: CI green on all three Node versions. Human reviews and merges.

---

## Out of scope (later phases)

- Replacing `node-jose` / Passport, API renames (`forRoot`), token changes → phases 2–3.
- Changesets, Trusted Publishing, deprecating the old npm package (`npm deprecate nestjs-authentication-module "Moved to @mik3dev/nestjs-auth"` — run manually by owner) → phase 7.
- Coverage to 80 % → phase 7.
