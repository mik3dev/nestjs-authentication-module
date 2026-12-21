# Phase 7c: docs and release tooling (design)

Status: approved by owner 2026-12-21. Date: 2026-12-21. Parent spec: `docs/specs/2026-12-13-revamp-design.md` §8 (supply chain and release) and §9 phase 7.

## 1. Intent

Make `@mik3dev/nestjs-auth` and its three sibling packages ready to publish, as an open-source portfolio piece, **without publishing anything**. Publishing to npm is the last step of the project, done by the owner after every flow is verified (standing decision). After 7c, a release is a deliberate, owner-approved, manual action; until then nothing in the repo can publish.

## 2. Goals

- Changesets drives versions and changelogs for the four packages.
- A publish workflow that uses npm Trusted Publishing (OIDC) with provenance and no stored npm token, runnable only by hand and only after an approval.
- Project docs a visitor expects: a real root README, API reference on GitHub Pages, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, per-package CHANGELOGs, a release runbook.
- The remaining CI items of spec §8: CodeQL and Renovate.
- A plan for the legacy npm package `nestjs-authentication-module`.

## 3. Non-goals

- Publishing any package, creating npm tokens, running `npm deprecate`, or changing anything on npmjs.com.
- Changing repo settings (enabling Pages, creating the environment, branch protection). The runbook lists them for the owner.
- Releasing `1.0.0`. Any change to library behaviour or public API.

## 4. Anti-goals (failure even if it "works")

- Any path where a merge, a push, a tag or a bot publishes to npm.
- A long-lived npm token anywhere (repo secrets, workflow, docs examples).
- Docs that leak the owner's email or any secret.
- Docs that drift from the code (README claims must match the exports and behaviour; CLAUDE.md is the reference for semantics).

## 5. Decisions (owner)

- **Release trigger: option A.** Changesets opens a "Version Packages" PR on pushes to `main`; publishing is a separate `workflow_dispatch` workflow gated by a protected GitHub environment with a required reviewer (the owner). Double brake: manual trigger + approval.
- **Versioning: alpha, lockstep.** The four packages are one Changesets `fixed` group and stay in Changesets pre mode with tag `alpha`. Releases are `1.0.0-alpha.N` until the owner decides on `1.0.0` (out of scope).
- **API docs: TypeDoc on GitHub Pages**, deployed only from `main`.
- **Legacy package: deprecate, never unpublish.** `nestjs-authentication-module` (versions `0.1.1-0`, `0.1.2-0`, `latest` = `0.1.2-0`, pre-revamp code with Passport and the fake-JWK fallback) gets `npm deprecate` on all versions, by the owner, right after the first publish of `@mik3dev/nestjs-auth`, with the message `Unmaintained and insecure (pre-revamp). Use @mik3dev/nestjs-auth instead.` 7c only documents this step.

## 6. Facts that constrain the design

- npm Trusted Publishing can only be configured for a package that already exists on the registry, and a new trusted-publisher config expires if no publish succeeds within 2 days (npm docs, trusted publishers / `npm trust`). So the **first publish of each of the four packages is manual** (owner's npm login with 2FA), then the trusted publisher is configured, then every later release goes through the workflow. None of the four `@mik3dev/*` names exist on npm today.
- All four `package.json` already have `publishConfig: { access: public, provenance: true }`, version `1.0.0-alpha.0`, a `repository` URL. Packages depend on each other via `workspace:^` / `workspace:*`, which must be rewritten to real ranges in the published tarball (pnpm does this on `pnpm publish` / `pnpm pack`).
- Repo conventions: pnpm `packageManager` pinned (`pnpm@12.29.0`), actions pinned by full SHA with a version comment, top-level `permissions: contents: read`, Node 24 for CI tooling, conventional commits, husky pre-commit (lint + typecheck + test), supply-chain settings in `pnpm-workspace.yaml` (`minimumReleaseAge: 10080`, `trustPolicy: no-downgrade`, `blockExoticSubdeps`, `strictDepBuilds`, `autoInstallPeers: false`).
- Examples (`examples/*`) and compat apps (`tests/*`) are private and never released.

## 7. Design

### 7.1 Changesets

- Dev deps at root: `@changesets/cli` (and only what the chosen changelog generator needs). `.changeset/config.json`: `fixed: [["@mik3dev/auth-crypto","@mik3dev/auth-envelope","@mik3dev/auth-password","@mik3dev/nestjs-auth"]]`, `access: public`, `baseBranch: main`, `ignore` / private handling so `examples/*` and `tests/*` are never versioned or published, internal dependency bumps keep `workspace:` protocol in source.
- Enter pre mode `alpha` (`.changeset/pre.json` committed). The current `1.0.0-alpha.0` is the starting point; the first changeset of 7c makes the first release `1.0.0-alpha.1` (builder: confirm how Changesets pre mode treats an existing `-alpha.0` and document the resulting first version; it must stay a `1.0.0-alpha.N`).
- A changeset describing the v1 revamp (the whole library) so the first CHANGELOG entry is meaningful.
- Root scripts: `changeset`, `version-packages` (`changeset version` + lockfile refresh), and `release` used only by the publish workflow.
- CI check (in `ci.yml`, PRs only): fail when a PR changes files under `packages/*/src` or a package's `package.json` without adding a changeset; documentation-only or test-only changes do not need one (builder defines the exact path rule and an escape hatch: an empty changeset).

### 7.2 Workflows

- **`release-pr.yml`** — on push to `main`: `changesets/action` in version mode only (no `publish` input), opens/updates the "Version Packages" PR. Permissions: `contents: write`, `pull-requests: write` only for that job. It must not have `id-token: write` and must not be able to publish.
- **`publish.yml`** — `on: workflow_dispatch` only (no push, tag, schedule or workflow_run triggers).
  - Refuses to run unless `github.ref == refs/heads/main` and the working tree has no pending changesets (the version PR was merged).
  - `environment: npm-publish` (protected; required reviewer configured by the owner).
  - Permissions: `contents: read`, `id-token: write` (OIDC), nothing else.
  - Steps: checkout (`persist-credentials: false`), pnpm + Node 24, `pnpm install --frozen-lockfile`, the full gate (lint, typecheck, test, build, `test:compat`, `test:scripts`, `check:package` ×4, `pnpm audit --prod --audit-level high`), then publish with provenance through OIDC, then create the git tags / GitHub release for the published version (builder: if tagging needs `contents: write`, put it in a separate job that runs after publish, so the OIDC job keeps minimal permissions).
  - Publishes all four at the same version, in dependency order, skipping a package whose version already exists (idempotent re-run after a partial failure).
  - Builder: verify against current npm and pnpm docs (Context7 / vendor docs) which client performs the OIDC trusted-publishing exchange and provenance (npm CLI version floor; whether `pnpm publish` supports it). If pnpm does not, use `pnpm pack` per package (rewrites `workspace:` ranges) and `npm publish <tarball> --provenance --access public` with a pinned npm version. No `NODE_AUTH_TOKEN` / `NPM_TOKEN` anywhere.
- **`docs.yml`** — builds TypeDoc on every PR (warnings as errors, no deploy) and on push to `main` deploys to GitHub Pages with the official Pages actions (`pages: write`, `id-token: write` scoped to the deploy job). Builds from source, not from published packages.
- **`codeql.yml`** — CodeQL for JavaScript/TypeScript on PRs, pushes to `main` and a weekly schedule; `security-events: write` on that job only.
- All new workflows follow the repo conventions in §6 (SHA-pinned actions, minimal permissions, `persist-credentials: false` where checkout is not used to push, concurrency groups).

### 7.3 Renovate

- `renovate.json` (or `.github/renovate.json5`): `minimumReleaseAge: "7 days"` (matches pnpm), pin GitHub Actions digests, group non-major dev deps, keep peer ranges `^11.0.0 || ^12.0.0` untouched (no range widening/narrowing for peers), lockfile maintenance off or weekly, no automerge. The app itself is installed by the owner (runbook).

### 7.4 Docs

- **Root `README.md`** (landing page): one-paragraph pitch; packages table (name, purpose, Node floor); feature highlights (Ed25519 default, ML-DSA-65 opt-in, kid rotation, opaque rotating refresh tokens with reuse detection, revocation, global guard and decorators, cookie + CSRF, argon2id passwords with pepper, envelope encryption with X-Wing); compatibility matrix (Nest 11 CJS / Nest 12 ESM, Node `>=22.12.0`, `>=24.7.0` for password / envelope / ML-DSA); install (alpha tag); a short issuer + resource-server quick start that matches the real API; links to package READMEs, `examples/`, the API docs URL, SECURITY, CONTRIBUTING; a "Migrating from `nestjs-authentication-module`" note (old package deprecated, no API compatibility, start from the quick start). Badges only for things that exist (CI, license; npm badges only after publishing — builder may omit them).
- **TypeDoc**: one site covering the four packages and the `nestjs-auth` subpaths `/envelope` and `/password`, entry points from each package's public exports (not internal files). Every exported symbol has a TSDoc summary; TypeDoc runs with `treatWarningsAsErrors` (or equivalent) so a missing doc fails the PR build. Adding TSDoc comments to exported symbols is in scope; changing code is not.
- **`SECURITY.md`**: supported versions (latest alpha), report privately through GitHub private vulnerability reporting (owner enables it; runbook), no email address, what to include, response expectations stated as best effort, scope (the four packages; examples are demo code, issues there are welcome but lower priority), the documented security properties and non-goals (link to CLAUDE.md-level rules only where public docs exist: package READMEs).
- **`CONTRIBUTING.md`**: prerequisites (Node 24 via `.nvmrc`, pnpm), setup, the commands from CLAUDE.md (lint, typecheck, test, build, compat, examples, check:package), conventional commits, changesets (when and how), PR flow (branch + PR, human review, never push to main), security-sensitive areas and the testing rules (no mocking jose, runtime-generated keys, never commit key material).
- **`CODE_OF_CONDUCT.md`**: Contributor Covenant 2.1, enforcement contact through GitHub (maintainer profile / private reporting), no email.
- **CHANGELOGs**: generated by Changesets per package; not hand-written beyond the first changeset text.
- **`docs/RELEASING.md`** (runbook, owner steps in order):
  1. Repo settings: create environment `npm-publish` with the owner as required reviewer and deployment branch `main` only; enable GitHub Pages (source: GitHub Actions); enable private vulnerability reporting; install Renovate.
  2. First publish (once per package, by hand): `npm login` with 2FA, build, `pnpm pack`, `npm publish <tarball> --access public --tag alpha` in dependency order (auth-crypto, auth-password, auth-envelope, nestjs-auth), verify on npmjs.com. Note: provenance is not available for this manual publish.
  3. Configure the trusted publisher for each package (repo, workflow `publish.yml`, environment `npm-publish`), via npmjs.com or `npm trust`; run the first workflow publish within 2 days or the config expires.
  4. Restrict token publishing on each package once trusted publishing works.
  5. Deprecate the legacy package: `npm deprecate nestjs-authentication-module "Unmaintained and insecure (pre-revamp). Use @mik3dev/nestjs-auth instead."`, then verify with `npm view`.
  6. Regular release: merge the "Version Packages" PR, run `publish.yml` from `main`, approve the environment, check provenance on npmjs.com.
  7. Leaving pre mode for `1.0.0` (when the owner decides): `changeset pre exit`, version PR, publish.
- **CLAUDE.md**: a short "Release and docs" section (Changesets fixed group + pre mode, the workflows and their triggers, "nothing publishes on merge", RELEASING.md pointer) and the phase 7c status line.

## 8. Verification (what "done" means)

- `pnpm changeset status` works; `changeset version` run in a scratch copy produces `1.0.0-alpha.N` for all four and leaves `examples/*` / `tests/*` untouched (builder records the output, does not commit the version bump).
- `pnpm pack` per package shows `workspace:` ranges rewritten to real ranges, and `check:package` stays green.
- TypeDoc builds with zero warnings locally.
- Every new workflow passes `actionlint` (or an equivalent YAML/schema check) locally, and a static check that `publish.yml` has only `workflow_dispatch`, the environment, and `id-token: write` only in the publish job; `release-pr.yml` has no `id-token`.
- Full existing gate stays green (lint, typecheck, test, build, test:compat, test:scripts, check:package ×4, audit, test:examples).
- Docs checked against the code: every code snippet in the root README compiles (builder: a typecheck of the snippets, e.g. extracted into a throwaway file under a test fixture, or a doc test).
- CI on the PR: new jobs green (docs build, CodeQL, changeset check); `release-pr.yml`, `publish.yml` and the Pages deploy cannot be exercised before merge and settings; the runbook covers their first run.

## 8a. Calls made after the builder check (author's calls, owner may override)

- **Version numbers.** `1.0.0-alpha.0` (current `main`) is what the owner publishes by hand in RELEASING step 2; it is never produced by Changesets. The first changeset of 7c then makes `1.0.0-alpha.1`, which is the first workflow publish and must happen within the 2-day trusted-publisher window (runbook order: manual publish of alpha.0, configure trusted publishers, merge the Version Packages PR, run `publish.yml`). If Changesets pre mode cannot turn `1.0.0-alpha.0` + the 7c changeset into `1.0.0-alpha.1`, the builder may use whatever bump type gives `1.0.0-alpha.1` and documents it; any other version line (`1.0.1-*`, `2.0.0-*`) is a failure.
- **Dist-tags.** Every publish uses `--tag alpha`. On a package's very first publish npm also points `latest` at that version (it is the only one); the README installs with `@alpha`. Moving `latest` deliberately is part of leaving pre mode, not 7c.
- **Optional peers.** `nestjs-auth` keeps `workspace:^` for its optional peers; Changesets config sets `onlyUpdatePeerDependentsWhenOutOfRange: true`, so the lockstep group never escalates to a major because of the peer bump. Published peer range becomes `^1.0.0-alpha.N`, which is fine because the group moves together.
- **Pages URL.** Default `https://mik3dev.github.io/nestjs-authentication-module/`, no custom domain.
- **Changeset-required check exemptions.** Skips the `changeset-release/*` branch (the Version Packages PR) and PRs authored by Renovate; a Renovate bump of a runtime dependency gets its changeset from the owner when merging, noted in CONTRIBUTING.
- **Version Packages PR and CI (owner decision).** `release-pr.yml` uses the default `GITHUB_TOKEN`, so GitHub does not run `pull_request` workflows on the Version Packages PR. Accepted: that PR only changes versions and CHANGELOGs, and `publish.yml` runs the full gate before publishing. No PAT and no GitHub App. RELEASING.md says how to get checks on it if wanted (close and reopen the PR) and that the repo setting "Allow GitHub Actions to create and approve pull requests" must be on for the action to open the PR. `main` has no branch protection today; if the owner adds required checks later, the runbook notes the PR then needs the close/reopen step before merging.

## 9. Left to the builder

- Exact Changesets changelog generator (default vs GitHub-linked; GitHub-linked needs a token in the release-pr job — prefer the default unless it is free).
- TypeDoc plugin set and theme (keep minimal; monorepo entry-point strategy).
- File layout of docs (root vs `.github/` for SECURITY / CONTRIBUTING / CODE_OF_CONDUCT; root preferred for visibility).
- Whether the changeset-required check is a small script under `scripts/` (with a `node --test` test, matching `test:scripts`) or an existing action.
