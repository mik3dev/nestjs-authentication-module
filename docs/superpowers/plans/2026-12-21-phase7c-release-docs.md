# Phase 7c Release Tooling and Docs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the four `@mik3dev/*` packages ready to publish (Changesets, a manual + approved OIDC publish workflow, API docs on Pages, project docs, CodeQL, Renovate) without publishing anything.

**Architecture:** Changesets in pre mode `alpha` with one `fixed` group drives versions and CHANGELOGs; `release-pr.yml` only opens the Version Packages PR; `publish.yml` is `workflow_dispatch` + protected environment + OIDC and reruns the full gate. Small, testable Node scripts under `scripts/` (with `node --test`, run by `pnpm test:scripts`) hold every rule that a test should pin (changeset check, workflow static checks, README snippet typecheck).

**Tech Stack:** pnpm 12 workspace, `@changesets/cli`, `changesets/action`, TypeDoc, GitHub Actions (CodeQL, Pages), Renovate, Node 24.

**Spec:** `docs/superpowers/specs/2026-12-21-phase7c-release-docs-design.md` (owner-approved, commit bb9d24f). Read §5, §6, §7, §8 and §8a before any task.

## Global Constraints

- Nothing publishes on merge, push, tag, schedule or bot: only `publish.yml` via `workflow_dispatch`, from `main`, behind environment `npm-publish`.
- No npm token anywhere (`NPM_TOKEN`, `NODE_AUTH_TOKEN`, `.npmrc` auth lines): OIDC only. No PAT, no GitHub App secret.
- Version line `1.0.0-alpha.N` for all four packages together; the first Changesets release is `1.0.0-alpha.1`. Any `1.0.1-*` / `2.0.0-*` result is a failure.
- `fixed: [["@mik3dev/auth-crypto","@mik3dev/auth-envelope","@mik3dev/auth-password","@mik3dev/nestjs-auth"]]`, pre mode tag `alpha`, `onlyUpdatePeerDependentsWhenOutOfRange: true`; `examples/*` and `tests/*` are never versioned or published.
- Every publish uses `--tag alpha`; provenance on (OIDC).
- Legacy package deprecation message, verbatim: `Unmaintained and insecure (pre-revamp). Use @mik3dev/nestjs-auth instead.` (runbook only; never executed).
- Pages URL: `https://mik3dev.github.io/nestjs-authentication-module/`.
- Workflow conventions (copy from `.github/workflows/ci.yml`): actions pinned by full SHA with `# vX.Y.Z` comment, top-level `permissions: contents: read`, per-job extra permissions only where needed, `persist-credentials: false` unless the job pushes, `pnpm/action-setup` + `actions/setup-node` with Node 24, `pnpm install --frozen-lockfile`, concurrency groups.
- New dev deps obey `pnpm-workspace.yaml` (`minimumReleaseAge: 10080`: pick versions older than 7 days; `strictDepBuilds`: no new install scripts allowed).
- Docs never contain the owner's email, secrets, tokens or key material. Security contact is GitHub private vulnerability reporting.
- Library source changes are limited to TSDoc comments on exported symbols; no behaviour or API change.
- Commits: conventional commits, one per task step group, trailer exactly `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, pre-commit hook must pass, never `--no-verify`, never push.
- Every Bash command starts with `source ~/.nvm/nvm.sh && nvm use 24 >/dev/null;`.

## Review Focus

1. `publish.yml` re-run after a partial failure (two of four published): the rerun must skip existing versions and publish the rest, not fail on the first `EPUBLISHCONFLICT` (Task 4 test on the skip logic).
2. A Version Packages PR merged while new changesets landed meanwhile: `publish.yml` must refuse when `.changeset/*.md` (other than README/config) exist on `main` (Task 4 guard test).
3. Published tarball of `@mik3dev/nestjs-auth` must carry real ranges for `@mik3dev/auth-crypto` and the optional peers, never `workspace:` (Task 1 pack check).
4. A PR that only edits a package README or a `*.spec.ts` must not be forced to add a changeset; a PR that edits `packages/*/src/**/*.ts` (non-spec) or a package `package.json` must (Task 2 tests).
5. README quick-start snippets drifting from the real API: they must typecheck against the built packages (Task 7 snippet check).

---

### Task 1: Changesets setup and pre mode

**Files:**
- Modify: `package.json` (root dev dep `@changesets/cli`; scripts `changeset`, `version-packages`, `release`)
- Create: `.changeset/config.json`, `.changeset/README.md`, `.changeset/pre.json` (via `changeset pre enter alpha`), `.changeset/v1-revamp.md`
- Create: `scripts/check-pack.mjs`, `scripts/check-pack.test.mjs`
- Modify: `pnpm-lock.yaml`

**Interfaces:**
- Produces: root scripts `changeset` (`changeset`), `version-packages` (`changeset version && pnpm install --lockfile-only`), `release` (`node scripts/publish.mjs`, created in Task 4). `scripts/check-pack.mjs <pkgDir>`: packs with `pnpm pack` into a temp dir, reads the tarball's `package.json`, exits 1 listing any dependency / peerDependency / optionalDependency value starting with `workspace:`. Exported `findWorkspaceRanges(manifest: object): string[]` (names with a `workspace:` value).

- [ ] **Step 1: Write the failing test** `scripts/check-pack.test.mjs`:
  - `findWorkspaceRanges({ dependencies: { a: 'workspace:^' }, peerDependencies: { b: '^1.0.0' } })` deep-equals `['a']`.
  - `findWorkspaceRanges({ optionalDependencies: { c: 'workspace:*' } })` deep-equals `['c']`.
  - `findWorkspaceRanges({})` deep-equals `[]`.
- [ ] **Step 2:** `pnpm test:scripts` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement `scripts/check-pack.mjs`** (stdlib only: `node:child_process`, `node:fs`, `node:os`, `node:zlib` + a tar reader of ~20 lines, or `tar -xzf` via `execFileSync`; no new deps).
- [ ] **Step 4:** `pnpm test:scripts` — Expected: PASS. Then `pnpm build && for p in packages/*; do node scripts/check-pack.mjs $p; done` — Expected: exit 0 for all four (pnpm rewrote `workspace:`).
- [ ] **Step 5: Changesets config.** Add `@changesets/cli` (version older than 7 days). `.changeset/config.json`: `$schema`, `changelog: "@changesets/cli/changelog"`, `commit: false`, `fixed` as in Global Constraints, `linked: []`, `access: "public"`, `baseBranch: "main"`, `updateInternalDependencies: "patch"`, `ignore: []` (examples/tests are `private: true`; set `privatePackages: { version: false, tag: false }`), `___experimentalUnsafeOptions_WILL_CHANGE_IN_PATCH: { onlyUpdatePeerDependentsWhenOutOfRange: true }`. Run `pnpm changeset pre enter alpha`.
- [ ] **Step 6: First changeset** `.changeset/v1-revamp.md`: frontmatter lists the four packages; bump type = whatever yields `1.0.0-alpha.1` (start with `patch`); body: 3-6 lines summarising the v1 revamp (jose, KeyStore, Ed25519 default, ML-DSA-65 opt-in, rotating refresh tokens + revocation, Nest DX, auth-password, auth-envelope, Nest modules), no marketing.
- [ ] **Step 7: Dry run in a scratch copy** (`git worktree add /private/tmp/claude-501/s/268279725669/scratchpad/7c-version HEAD`, there `pnpm install --frozen-lockfile && pnpm version-packages`). Expected: all four `package.json` at `1.0.0-alpha.1`, each gets a `CHANGELOG.md`, no file under `examples/` or `tests/` changes, `nestjs-auth` peer ranges stay `workspace:^`. If the bump gives another line, change the bump type and retry; record the final type and output in the report. Remove the worktree (`git worktree remove --force` on that scratch path only).
- [ ] **Step 8:** `pnpm changeset status` — Expected: lists the four packages, exit 0.
- [ ] **Step 9: Commit** `chore(release): changesets with fixed alpha pre mode`.

### Task 2: Changeset-required PR check

**Files:**
- Create: `scripts/check-changeset.mjs`, `scripts/check-changeset.test.mjs`
- Modify: `.github/workflows/ci.yml` (new job `changeset`, PRs only)

**Interfaces:**
- Produces: exported `needsChangeset({ files: string[], branch: string, author: string }): { required: boolean, reason: string }` and `hasChangeset(files: string[]): boolean` (true if any added file matches `.changeset/*.md` other than `README.md`). CLI: `node scripts/check-changeset.mjs --base <sha> --head <sha> --branch <name> --author <login>` uses `git diff --name-only --diff-filter=AMR base...head`, exits 1 with a constant message `this PR changes a published package; add a changeset (pnpm changeset) or an empty one (pnpm changeset --empty)` when required and missing.

- [ ] **Step 1: Write failing tests** (`node:test`):
  - `packages/auth-crypto/src/jwt.ts` → required true.
  - `packages/nestjs-auth/package.json` → required true.
  - `packages/auth-crypto/src/jwt.spec.ts`, `packages/nestjs-auth/src/__fixtures__/keys.ts`, `packages/auth-password/README.md`, `docs/x.md`, `examples/auth-server/src/main.ts` → required false.
  - branch `changeset-release/main` with `packages/auth-crypto/package.json` → required false.
  - author `renovate[bot]` with `packages/auth-crypto/package.json` → required false.
  - `hasChangeset(['.changeset/brave-cats.md'])` true; `hasChangeset(['.changeset/README.md','.changeset/config.json'])` false.
- [ ] **Step 2:** `pnpm test:scripts` — Expected: FAIL.
- [ ] **Step 3: Implement** (spec/test/fixture rule: paths containing `.spec.` or `.test.` or `/__fixtures__/` do not count).
- [ ] **Step 4:** `pnpm test:scripts` — Expected: PASS.
- [ ] **Step 5: CI job** `changeset` in `ci.yml`: `if: github.event_name == 'pull_request'`, checkout with `fetch-depth: 0`, Node 24, run the CLI with `${{ github.event.pull_request.base.sha }}`, `${{ github.sha }}`, `${{ github.head_ref }}`, `${{ github.event.pull_request.user.login }}` passed through `env:` (never interpolated into `run:`, to avoid expression injection). No pnpm install needed (stdlib only).
- [ ] **Step 6:** Run the CLI locally against `main...HEAD` — Expected: exit 0 (Task 1 added a changeset).
- [ ] **Step 7: Commit** `ci: require a changeset for published package changes`.

### Task 3: Version Packages PR workflow

**Files:**
- Create: `.github/workflows/release-pr.yml`
- Create: `scripts/check-workflows.mjs`, `scripts/check-workflows.test.mjs`

**Interfaces:**
- Produces: `scripts/check-workflows.mjs` (stdlib only, no YAML dependency: checks are line/regex based on the exact keys below, which the workflows must write in block style) exports `checkReleasePr(text: string): string[]`, `checkPublish(text: string): string[]` (each returns violation messages, empty = OK). CLI runs both against the real files and exits 1 on any violation. Task 4 extends `checkPublish`.

- [ ] **Step 1: Failing tests** for `checkReleasePr`: OK for a fixture with `on: push: branches: [main]`, job permissions `contents: write` + `pull-requests: write`; violations for: an `id-token` permission anywhere, a `publish:` input to `changesets/action`, an `npm publish` / `pnpm publish` / `changeset publish` string, any `uses:` not pinned to a 40-hex SHA, any trigger other than `push` to `main`.
- [ ] **Step 2:** `pnpm test:scripts` — FAIL.
- [ ] **Step 3: Implement** `checkReleasePr` and the CLI.
- [ ] **Step 4: Write `release-pr.yml`**: `on: push: branches: [main]`, top-level `permissions: contents: read`, concurrency `release-pr-${{ github.ref }}`, one job `version` with `permissions: contents: write, pull-requests: write`, checkout (credentials needed for the action to push the branch: keep the default `persist-credentials`), pnpm + Node 24, `pnpm install --frozen-lockfile`, `changesets/action` pinned by SHA with `version: pnpm version-packages`, `title: "chore(release): version packages"`, `commit: "chore(release): version packages"`, env `GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}` only.
- [ ] **Step 5:** `pnpm test:scripts` and `node scripts/check-workflows.mjs` — PASS; `actionlint .github/workflows/release-pr.yml` (install via `brew install actionlint` or download a pinned release binary into the scratchpad; record which) — no errors.
- [ ] **Step 6: Commit** `ci: open the version packages pr with changesets`.

### Task 4: Manual publish workflow (OIDC)

**Files:**
- Create: `.github/workflows/publish.yml`, `scripts/publish.mjs`, `scripts/publish.test.mjs`
- Modify: `scripts/check-workflows.mjs`, `scripts/check-workflows.test.mjs`

**Interfaces:**
- Consumes: `check-pack.mjs` (Task 1), root `release` script (Task 1).
- Produces: `scripts/publish.mjs` exports `PUBLISH_ORDER = ['@mik3dev/auth-crypto','@mik3dev/auth-password','@mik3dev/auth-envelope','@mik3dev/nestjs-auth']`, `pendingChangesets(files: string[]): string[]`, `planPublish(pkgs: {name,version}[], published: (name, version) => boolean): {name,version}[]` (order = `PUBLISH_ORDER`, drops already-published, throws `versions differ in the fixed group` if the four versions are not equal, throws `version is not 1.0.0-alpha.N` if any version fails `/^1\.0\.0-alpha\.\d+$/` while `.changeset/pre.json` mode is `pre`). CLI (`pnpm release`): refuses with a pending-changeset error, plans, for each item runs `pnpm pack` into a temp dir then `npm publish <tarball> --provenance --access public --tag alpha` (or `pnpm publish` if Step 1 research shows it supports OIDC trusted publishing; record the decision), stops on the first failure.

- [ ] **Step 1: Research** (Context7 / npm and pnpm docs): which client does the trusted-publishing OIDC exchange, the npm CLI floor for it, whether `id-token: write` + `--provenance` is all that is needed, and how to pin npm in the job (`npm i -g npm@<version>` with an exact version older than 7 days). Write findings into the task report.
- [ ] **Step 2: Failing tests** `scripts/publish.test.mjs`:
  - `planPublish` with four `1.0.0-alpha.1` and nothing published returns the four in `PUBLISH_ORDER`.
  - with `auth-crypto` and `auth-password` published returns `auth-envelope`, `nestjs-auth` only.
  - with one package at `1.0.0-alpha.2` throws `versions differ in the fixed group`.
  - with all at `1.0.1-alpha.0` throws `version is not 1.0.0-alpha.N`.
  - `pendingChangesets(['.changeset/README.md','.changeset/config.json','.changeset/pre.json','.changeset/x.md'])` deep-equals `['.changeset/x.md']`.
  - `checkPublish` violations for: a trigger other than `workflow_dispatch`; no `environment: npm-publish`; `id-token: write` on any job other than the publish job; `contents: write` on the publish job; any `NPM_TOKEN` / `NODE_AUTH_TOKEN` / `_authToken` string; an unpinned `uses:`; missing `if: github.ref == 'refs/heads/main'` on the publish job.
- [ ] **Step 3:** `pnpm test:scripts` — FAIL.
- [ ] **Step 4: Implement** `scripts/publish.mjs` (the `published` check runs `npm view <name>@<version> version`; a 404 means not published, any other error aborts) and extend `checkPublish`.
- [ ] **Step 5: Write `publish.yml`**: `on: workflow_dispatch` only; top-level `permissions: contents: read`; concurrency `publish` with `cancel-in-progress: false`.
  - Job `gate`: `if: github.ref == 'refs/heads/main'`, runs the full gate (`pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm build`, `pnpm test:compat`, `pnpm test:scripts`, `check:package` for the four, `pnpm audit --prod --audit-level high`, `node scripts/check-pack.mjs` for the four); `persist-credentials: false`.
  - Job `publish`: `needs: gate`, `if: github.ref == 'refs/heads/main'`, `environment: npm-publish`, `permissions: contents: read, id-token: write`, install, build, pinned npm, `pnpm release`.
  - Job `tag`: `needs: publish`, `permissions: contents: write`, creates tag `v<version>` and a GitHub release whose body is the `nestjs-auth` CHANGELOG section for that version (`gh release create`, `GH_TOKEN: ${{ github.token }}`); skips if the tag exists.
- [ ] **Step 6:** `pnpm test:scripts`, `node scripts/check-workflows.mjs`, `actionlint` — PASS / no errors. `node scripts/publish.mjs --dry-run` (add the flag: plan only, no pack/publish) on the branch — Expected: refuses with the pending-changeset error (the Task 1 changeset is pending), which proves the guard.
- [ ] **Step 7: Commit** `ci: manual approved publish workflow with npm trusted publishing`.

### Task 5: TypeDoc API reference and Pages deploy

**Files:**
- Create: `typedoc.json` (root), `.github/workflows/docs.yml`
- Modify: root `package.json` (dev dep `typedoc`, script `docs`), `scripts/check-workflows.mjs` + test (`checkDocs`), `.gitignore` (`docs-site/`), TSDoc comments in `packages/*/src` exported symbols only

**Interfaces:**
- Produces: `pnpm docs` builds the site into `docs-site/` with zero warnings; `checkDocs(text)` violations: deploy job not restricted to `push` on `main`, `pages: write` / `id-token: write` outside the deploy job, unpinned `uses:`.

- [ ] **Step 1:** Add `typedoc` (older than 7 days; no plugins unless a monorepo plugin is required, then record why). `typedoc.json`: `entryPoints` = `packages/auth-crypto/src/index.ts`, `packages/auth-password/src/index.ts`, `packages/auth-envelope/src/index.ts`, `packages/nestjs-auth/src/index.ts`, `packages/nestjs-auth/src/envelope/index.ts`, `packages/nestjs-auth/src/password/index.ts` (confirm the real entry files from each package's tsdown config / exports; module names match the import specifiers, e.g. `@mik3dev/nestjs-auth/envelope`), `out: docs-site`, `treatWarningsAsErrors: true`, `excludePrivate`, `excludeInternal`, `readme: README.md`, `githubPages: true`, `name: "@mik3dev/nestjs-auth"`.
- [ ] **Step 2:** `pnpm docs` — Expected: FAIL listing undocumented exports (this is the RED).
- [ ] **Step 3:** Add TSDoc summaries (one or two sentences, accurate per CLAUDE.md / package READMEs, `@example` only where the README already has one) to every symbol reported. No code changes.
- [ ] **Step 4:** `pnpm docs` — Expected: exit 0, zero warnings; `pnpm lint && pnpm typecheck && pnpm test` still green.
- [ ] **Step 5: Tests + `docs.yml`**: failing `checkDocs` tests first, then the workflow: `on: pull_request` and `push: branches: [main]`; job `build` (contents read) runs `pnpm docs` and, on push only, `actions/upload-pages-artifact`; job `deploy` `if: github.event_name == 'push' && github.ref == 'refs/heads/main'`, `needs: build`, `permissions: pages: write, id-token: write`, `environment: github-pages`, `actions/deploy-pages`. All SHA-pinned.
- [ ] **Step 6:** `pnpm test:scripts`, `node scripts/check-workflows.mjs`, `actionlint` — PASS.
- [ ] **Step 7: Commit** `docs: typedoc api reference deployed to github pages` (TSDoc comments may be a separate prior commit `docs: tsdoc for public exports`).

### Task 6: CodeQL and Renovate

**Files:**
- Create: `.github/workflows/codeql.yml`, `renovate.json`
- Modify: `scripts/check-workflows.mjs` + test (`checkCodeql`), `scripts/check-renovate.test.mjs` (or a case in check-workflows.test)

**Interfaces:**
- Produces: `checkCodeql(text)` violations: `security-events: write` outside the analyze job, unpinned `uses:`, missing `schedule`.

- [ ] **Step 1: Failing tests**: `checkCodeql` cases above; a renovate test that parses `renovate.json` and asserts `minimumReleaseAge === "7 days"`, `automerge` absent or false everywhere, `pinDigests: true` for `github-actions`, a `packageRules` entry with `matchDepTypes: ["peerDependencies"]` and `enabled: false` (peer ranges untouched), `lockFileMaintenance.enabled === false`.
- [ ] **Step 2:** `pnpm test:scripts` — FAIL.
- [ ] **Step 3:** `codeql.yml`: `on: pull_request`, `push: branches: [main]`, `schedule` weekly; job `analyze` with `permissions: contents: read, security-events: write`; `github/codeql-action/init` + `analyze` pinned by SHA, `languages: javascript-typescript`, `build-mode: none`. `renovate.json`: `$schema`, `extends: ["config:recommended"]`, `minimumReleaseAge: "7 days"`, `internalChecksFilter: "strict"`, `packageRules` (group non-major devDependencies; disable `peerDependencies` updates; `github-actions` `pinDigests: true`), `lockFileMaintenance: { enabled: false }`, no automerge.
- [ ] **Step 4:** `pnpm test:scripts`, `node scripts/check-workflows.mjs`, `actionlint` — PASS; `npx --yes renovate-config-validator` only if its version is older than 7 days and needs no install scripts, else record that validation is by the test only.
- [ ] **Step 5: Commit** `ci: codeql analysis and renovate config`.

### Task 7: Root README landing page

**Files:**
- Modify: `README.md`
- Create: `scripts/check-readme-snippets.mjs`, `scripts/check-readme-snippets.test.mjs`, `tests/readme-snippets/` (private workspace package: `package.json` with `private: true`, deps `@mik3dev/nestjs-auth` `workspace:*` (injected, like the compat apps) + its peers, `tsconfig.json`, script `test` = `node ../../scripts/check-readme-snippets.mjs ../../README.md && tsc --noEmit -p .`)

**Interfaces:**
- Produces: `extractSnippets(markdown: string): { lang: string, code: string }[]` (fenced `ts` blocks only, skipping blocks preceded by `<!-- snippet:skip -->`); CLI writes each into `tests/readme-snippets/src/snippet-<n>.ts`, then `tsc --noEmit` typechecks them against the built dist. Runs under `pnpm test:compat` (it is under `tests/`).

- [ ] **Step 1: Failing tests** for `extractSnippets`: two `ts` blocks + one `bash` block → two snippets; a skipped block is excluded; an unterminated fence throws `unterminated code fence`.
- [ ] **Step 2:** `pnpm test:scripts` — FAIL; implement; PASS.
- [ ] **Step 3: Write `README.md`** per spec §7.4: pitch; packages table (name, purpose, Node floor: auth-crypto / nestjs-auth `>=22.12.0`, auth-password / auth-envelope `>=24.7.0`; ML-DSA-65 needs `>=24.7.0` with OpenSSL `>=3.5`); highlights; compatibility (Nest `^11.0.0 || ^12.0.0`, Nest 11 CJS / Nest 12 ESM); install `pnpm add @mik3dev/nestjs-auth@alpha`; quick start (issuer module registration + guarded route + resource server with `jwksUrl`) copied from real, tested usage in `packages/nestjs-auth/README.md` / examples; links (package READMEs, `examples/README.md`, API docs URL, SECURITY, CONTRIBUTING, RELEASING); "Migrating from `nestjs-authentication-module`" (deprecated, no API compatibility, start from the quick start). Badges: CI and license only.
- [ ] **Step 4:** `pnpm build && pnpm test:compat` — Expected: the readme-snippets package typechecks; break one snippet on purpose to see it fail, then revert (RED evidence).
- [ ] **Step 5: Commit** `docs: root readme landing page with typechecked snippets`.

### Task 8: SECURITY, CONTRIBUTING, CODE_OF_CONDUCT

**Files:**
- Create: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`
- Create: `scripts/check-docs-hygiene.mjs`, `scripts/check-docs-hygiene.test.mjs`

**Interfaces:**
- Produces: `findEmails(text): string[]` and `findSecrets(text): string[]` (PEM headers, `npm_` tokens, `ghp_` / `github_pat_` tokens, 43-char base64url runs next to `refresh`/`token`); CLI scans every tracked `*.md` at the root, `docs/`, `packages/*/README.md`, `examples/**/README.md` and exits 1 on a hit, except an allow-list of example placeholders (`user@example.com`, `admin@example.com` and any `@example.com` / `@example.org` address).

- [ ] **Step 1: Failing tests**: `findEmails('mail a@b.io')` → `['a@b.io']`; `findEmails('admin@example.com')` → `[]`; `findSecrets('-----BEGIN PRIVATE KEY-----')` non-empty; `findSecrets('npm_' + 'a'.repeat(36))` non-empty.
- [ ] **Step 2:** FAIL; implement; PASS; run the CLI on the repo — Expected: exit 0 (fix any real hit by replacing with an example address).
- [ ] **Step 3: Write the three files** per spec §7.4. `SECURITY.md`: supported versions (latest `1.0.0-alpha.N`), report via the repo's "Report a vulnerability" (GitHub private vulnerability reporting), what to include, best-effort response, scope (four packages; examples are demo code). `CONTRIBUTING.md`: Node 24 (`.nvmrc`), pnpm, setup and the commands from CLAUDE.md "Commands", conventional commits, when to add a changeset (`pnpm changeset`, `--empty`), Renovate PRs (maintainer adds a changeset when a runtime dep changes), PR flow, testing rules (no mocking jose, runtime-generated keys, never commit key material). `CODE_OF_CONDUCT.md`: Contributor Covenant 2.1 text, enforcement contact "the maintainer through GitHub (open a private vulnerability report or contact the maintainer listed on the repository)", no email.
- [ ] **Step 4:** Add a step `node scripts/check-docs-hygiene.mjs` to the existing `ci` job in `ci.yml` (and `node scripts/check-workflows.mjs` if Tasks 3-6 did not already). Run both locally — exit 0.
- [ ] **Step 5: Commit** `docs: security policy, contributing guide and code of conduct`.

### Task 9: Release runbook and CLAUDE.md

**Files:**
- Create: `docs/RELEASING.md`
- Modify: `CLAUDE.md` (status line: phase 7c done; new section "Release and docs"), `packages/*/README.md` only if a link to RELEASING or the API docs is needed

- [ ] **Step 1: Write `docs/RELEASING.md`** with the seven steps of spec §7.4 in that order, adapted to spec §8a: (1) repo settings: environment `npm-publish` (required reviewer = owner, deployment branches `main` only), Pages source "GitHub Actions", private vulnerability reporting on, "Allow GitHub Actions to create and approve pull requests" on, install the Renovate app; (2) manual first publish of `1.0.0-alpha.0` from current `main` (`npm login` with 2FA, `pnpm build`, `pnpm pack` per package, `npm publish <tarball> --access public --tag alpha` in `PUBLISH_ORDER`, no provenance on this one, verify `npm view`); (3) configure trusted publishers (repo `mik3dev/nestjs-authentication-module`, workflow `publish.yml`, environment `npm-publish`) and within 2 days merge the Version Packages PR (`1.0.0-alpha.1`) and run `publish.yml`; (4) restrict token publishing per package; (5) deprecate the legacy package with the exact message from Global Constraints, then `npm view nestjs-authentication-module deprecated`; (6) regular release; (7) leaving pre mode (`pnpm changeset pre exit`, then moving `latest`). Add the note that the Version Packages PR has no CI (owner decision) and how to get checks (close + reopen), and what to do after a partial publish failure (re-run `publish.yml`: it skips published versions).
- [ ] **Step 2: CLAUDE.md**: status line adds phase 7c; a short "Release and docs" section: Changesets fixed group + pre mode alpha, `release-pr.yml` (version PR only, no CI on it), `publish.yml` (workflow_dispatch + `npm-publish` environment + OIDC, full gate, skip published), `docs.yml` (TypeDoc → Pages), `codeql.yml`, `renovate.json`, the `scripts/` checks (`check-pack`, `check-changeset`, `check-workflows`, `check-readme-snippets`, `check-docs-hygiene`), "nothing publishes on merge", pointer to `docs/RELEASING.md`.
- [ ] **Step 3: Verify** `node scripts/check-docs-hygiene.mjs` exit 0; full gate: `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat && pnpm test:scripts`, `check:package` ×4, `pnpm audit --prod --audit-level high`, `pnpm test:examples`, `pnpm docs`, `node scripts/check-workflows.mjs`, `actionlint .github/workflows/*.yml`.
- [ ] **Step 4: Commit** `docs: release runbook and claude.md release section`.
