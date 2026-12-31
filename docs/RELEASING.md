# Releasing

Owner runbook for `@mik3dev/auth-crypto`, `@mik3dev/auth-password`, `@mik3dev/auth-envelope` and `@mik3dev/nestjs-auth`. The four packages are one Changesets `fixed` group (`1.0.0-alpha.N`, pre mode tag `alpha`) and always move together.

**Nothing publishes on merge, push, tag, schedule or bot.** The only publish path is `.github/workflows/publish.yml`, started by hand (`workflow_dispatch`) from `main` and approved in the `npm-publish` environment. No npm token exists anywhere: npm trusted publishing (OIDC) only.

## How the workflows fit

- `release-pr.yml` (push to `main`): the Changesets action opens or updates the "Version Packages" PR (versions + CHANGELOGs). It never publishes. It skips the PR when every pending changeset is empty.
- `publish.yml` (`workflow_dispatch`, `main` only), three jobs:
  1. `gate` (no `id-token`, no dependency cache): `pnpm install`, `node scripts/publish.mjs --dry-run`, lint, typecheck, test, test:scripts, `check-workflows`, `check-docs-hygiene`, build, `check:package` x4, test:compat, audit, then `node scripts/publish.mjs --pack-only` (it also refuses a packed `publishConfig` other than `access: public` + `provenance: true`, or a publish lifecycle script). It uploads the four tarballs and `release-plan.json` as the `release-tarballs` artifact (**retention 1 day**: approve the `npm-publish` run within 24 h; after that the publish job cannot download the artifact and you need a new run of the workflow, not just a re-run of the failed job).
  2. `publish` (environment `npm-publish`, `id-token: write`): no install, no build, no cache. It downloads the artifact, verifies the plan against the checkout and each tarball's sha256, asserts npm >= 11.5.1 (Node 24's bundled npm), and runs `npm publish <tgz> --provenance --access public --tag latest --registry=https://registry.npmjs.org/ --@mik3dev:registry=https://registry.npmjs.org/ --ignore-scripts` per tarball in `PUBLISH_ORDER` (auth-crypto, auth-password, auth-envelope, nestjs-auth). A version already on npm is skipped only when its `dist.integrity` is this run's tarball (sha512); other bytes there fail the job before anything is published. It refuses to run outside GitHub Actions, with a project `.npmrc` or with an `npm_config_*registry` variable pointing elsewhere.
  3. `tag` (`contents: write`): creates the `v<version>` tag and a GitHub (pre)release whose body is the four packages' CHANGELOG sections of that version (each under a `## <package>` heading, publish order, dependency-only sections included). An existing tag must point at the published commit (`GITHUB_SHA`, annotated tags dereferenced), else the job fails; if it does and its release exists, the job skips.
- `docs.yml`: TypeDoc build on every PR; deploy to Pages on push to `main`. `codeql.yml`: CodeQL on PR, `main` and weekly.
- `ci.yml` job `version-pr`: on a `changeset-release/*` PR by `github-actions[bot]` from this repo, runs the **base** revision's `scripts/check-version-pr.mjs` (the PR cannot rewrite the script; no copy on the base fails closed). It fails unless the PR only changes package versions, CHANGELOGs, consumed changesets (deleted, copied under `.changeset/pre/`) and `pre.json` bookkeeping: dependency values and lockfile specifiers stay byte-identical, a lockfile `link:` may only still point at its own package dir, every changed file is a mode 100644 blob (no symlink, gitlink or executable bit) and any `.github/` change fails. The job itself comes from the PR's own `ci.yml`, so a PR that edits `ci.yml` could drop it: it is a fence only as a required check (section 1) plus your review (step 6.2). `GITHUB_TOKEN` cannot push `.github/workflows/*` changes, so the bot itself cannot do that.

### The real fences

`workflow_dispatch` runs the workflow file of the ref you choose, so the `if: github.ref == 'refs/heads/main'` checks in the file are not a security boundary (a branch can edit them). The publish trust root is **whatever is on `main`**: a commit that reaches `main` is built by the gate and published with valid provenance. What protects publishing:

1. The `main` branch ruleset (section 1): every change lands through a reviewed PR, no force push or deletion, and nothing (GitHub Actions or another integration included) bypasses it. Without it, any `contents: write` token (the release-pr job's, or a compromised dependency running in it) could push to `main`, and GitHub does not run CI on pushes made by `GITHUB_TOKEN`.
2. The `v*` tag ruleset (section 1): only the publish workflow's `tag` job creates release tags; tags are never updated or deleted.
3. The `npm-publish` environment: deployment branches = `main` only, a required reviewer (you), "Allow administrators to bypass configured protection rules" **off**.
4. Your review before approving a publish run (section 6): the approval screen shows the run, not the diff.
5. The npm trusted-publisher binding on each package: repository `mik3dev/nestjs-authentication-module`, workflow `publish.yml`, environment `npm-publish`.
6. Trusted publishing must allow direct **publish** (npm "Allowed actions"), not only stage publish; otherwise `npm publish` from the workflow is refused.
7. A trusted-publisher config expires if no publish succeeds with it within 2 days of creating it (see step 3).

Not fences:

- `scripts/check-workflows.mjs` is a regression lint: a modified `publish.yml` on `main` can drop the step that runs it. It catches mistakes, not an attacker who can already change `main`.
- The sha256 hashes in `release-plan.json` travel in the same artifact as the tarballs: they detect corruption between the jobs, not tampering by the gate. What protects the publish job is that it runs no dependency code (no install, no build, no cache).

## 1. Repo settings (GitHub)

Mandatory **before the first workflow publish** (section 3):

- Settings > Rules > Rulesets: a **branch ruleset on `main`** (enforcement active): require a pull request before merging with **1 approving review** and **review from Code Owners** (add a `.github/CODEOWNERS` that names you, so a `github-actions[bot]` approval never counts), require the status checks of `ci.yml`, `docs.yml` and `codeql.yml` to pass, explicitly including **`Version Packages PR shape`** (the `version-pr` job; on other PRs it is skipped, which GitHub counts as passing), block force pushes, restrict deletions. Bypass list: empty, or, with a single maintainer who cannot approve their own PRs, only the Repository admin role in "pull requests only" mode (you merge your own reviewed PR; direct pushes stay blocked). Never put GitHub Actions or another integration on it.
- A **tag ruleset on `v*`** (enforcement active): restrict **updates and deletions**, empty bypass list. Do not restrict creations: on a user-owned repository a ruleset cannot list the GitHub Actions integration as a bypass actor (GitHub refuses it: it must belong to an organization), so a creation rule would also block the publish workflow's `tag` job. Creating a `v*` tag therefore stays open to anyone with write access (you, and any workflow with `contents: write`: today `release-pr.yml`, whose steps are allowlisted by `check-workflows`, and the `tag` job). Tags can never be moved or deleted, and the `tag` job fails on a tag that does not point at the published commit, so a pre-created tag cannot pass as the release. If the repository moves to an organization, add the creation rule with the GitHub Actions integration as the only bypass.
- Settings > Environments: create `npm-publish`; required reviewer = you; deployment branches = **selected branches: `main` only**; "Allow administrators to bypass configured protection rules" **off**. "Prevent self-review" cannot be on with a single maintainer (you are the only reviewer and you start the run): leave it off and do the approver review in section 6 deliberately; turn it on once a second maintainer can approve.
- Settings > Pages: source **GitHub Actions**. Check the auto-created `github-pages` environment allows `main` (deployment branch rule). Site: <https://mik3dev.github.io/nestjs-authentication-module/>.
- Settings > Code security: enable **private vulnerability reporting** (SECURITY.md links to it) and **code scanning** with CodeQL **default setup OFF** (the repo has its own `codeql.yml`; both on would conflict).
- Settings > Actions > General: enable **Allow GitHub Actions to create and approve pull requests** (needed by `release-pr.yml` to open the PR). The checkbox also lets `GITHUB_TOKEN` approve PRs: the `main` ruleset's required review must be one an Actions approval cannot satisfy (CODEOWNERS review by you), so a bot approval never counts.
- Install the **Renovate** GitHub App on the repo. Once, outside the repo (heavy install, deliberately not a dependency): `npx --yes --package renovate -- renovate-config-validator --strict renovate.json`, run with a copy of `renovate.json` from a directory outside the repo.

## 2. First publish by hand: `1.0.0-alpha.0`

Trusted publishing can only be configured on a package that exists, so the first version is published manually from current `main` (never by Changesets). No provenance on this one: every package has `publishConfig.provenance: true`, which fails outside CI, so the manual command passes `--provenance=false`.

Run each part below separately. (a) and (c) are subshells, so `set -e` never kills your interactive shell; the arrays work in bash and zsh. Set `OUT` once, in the shell you use for all three parts, to a directory you keep until the publish is done.

(a) Build, pack, inspect (from the repo root):

```bash
export OUT="$(mktemp -d)"; echo "tarballs: $OUT"
(
  set -euo pipefail
  git switch main && git pull --ff-only
  pnpm install --frozen-lockfile && pnpm build
  pkgs=(auth-crypto auth-password auth-envelope nestjs-auth)   # PUBLISH_ORDER
  for d in "${pkgs[@]}"; do
    node scripts/check-pack.mjs "packages/$d"                  # packs with real (not workspace:) ranges
    (cd "packages/$d" && pnpm pack --pack-destination "$OUT")
    # the exact tarball that will be published must have no workspace: range
    n="$(tar -xzOf "$OUT/mik3dev-$d-1.0.0-alpha.0.tgz" package/package.json | grep -c 'workspace:' || true)"
    [ "$n" = 0 ] || { echo "workspace: range left in $d" >&2; exit 1; }
  done
)
```

(b) Log in, interactive, on its own: `npm login` (2FA).

(c) Dry run on one tarball, then publish in order (stops at the first failure, so a package never publishes without its dependencies):

```bash
(
  set -euo pipefail
  pkgs=(auth-crypto auth-password auth-envelope nestjs-auth)
  npm publish "$OUT/mik3dev-auth-crypto-1.0.0-alpha.0.tgz" --dry-run --provenance=false --tag alpha --access public
  for d in "${pkgs[@]}"; do
    npm publish "$OUT/mik3dev-$d-1.0.0-alpha.0.tgz" --provenance=false --access public --tag alpha
  done
  for d in "${pkgs[@]}"; do npm view "@mik3dev/$d" dist-tags; done
)
npm logout
```

Resume after a partial manual publish: `npm view @mik3dev/<pkg>@1.0.0-alpha.0 version` prints the version when it is already on npm; skip those packages (keep the order) and publish the rest from the tarballs still in `$OUT` (if the shell is gone, re-run part (a) first). Do not republish a version.

Notes: use `pnpm pack` (it rewrites `workspace:` ranges; plain `npm pack` does not). npm sets `latest` on a package's first publish even with `--tag alpha`, so `latest` points at this provenance-less alpha.0 until the first workflow release replaces it (workflow releases publish with `--tag latest`, see section 6).

## 3. Trusted publishers, then the first workflow publish (within 2 days)

1. Before creating trusted publishers, check that the section 1 rulesets are active, then close and reopen the "Version Packages" PR (it brings `1.0.0-alpha.1`) so CI runs on it (`version-pr` included), review and merge it, pull `main` and run `pnpm release` (dry run: guards + versions). This protects the 2-day window: fix any failure first.
2. Then, for each of the four packages, either on npmjs.com (Settings > Trusted Publisher > GitHub Actions: repository `mik3dev/nestjs-authentication-module`, workflow `publish.yml`, environment `npm-publish`, allowed actions include **publish**) or with the CLI, run by you interactively (needs a recent npm that has `npm trust`, check `npm help trust`, account 2FA and an existing package):
   `npm trust github @mik3dev/<pkg> --repo mik3dev/nestjs-authentication-module --file publish.yml --env npm-publish --allow-publish`
   Without `--allow-publish`, newer configs are stage-only and the workflow's `npm publish` is refused. Check the flags with `npm help trust`.
3. The config expires if no publish succeeds within 2 days: continue immediately.
4. Actions > Publish > Run workflow, branch `main`. Before approving the `npm-publish` environment (within 24 h), do the approver check of section 6. Check the run: gate green, publish, tag.
5. Verify on npmjs.com: provenance badge on each package at `1.0.0-alpha.1`, dist-tag `latest` = `1.0.0-alpha.1` on all four packages.

## 4. Restrict token publishing

On each package (npmjs.com > Settings > Publishing access): require 2FA and disallow tokens, so only trusted publishing (and your interactive 2FA login) can publish. Do this only after step 3 succeeded.

## 5. Deprecate the legacy package

After the first publish of the new packages. Deprecate, never unpublish:

```bash
npm deprecate nestjs-authentication-module "Unmaintained and insecure (pre-revamp). Use @mik3dev/nestjs-auth instead."
npm view nestjs-authentication-module deprecated
```

The `view` must print the message.

## 6. Regular release

1. Land changes with a changeset each (`pnpm changeset`; CI's changeset check enforces it).
2. `release-pr.yml` keeps the "Version Packages" PR current. Before merging it: **close and reopen it** (mandatory: the PR is pushed with `GITHUB_TOKEN`, so CI, the `version-pr` shape check included, runs only after a reopen), wait for green checks, review it (all four packages on one version, only versions / CHANGELOGs / `.changeset/`, **no `.github/` change**, `Version Packages PR shape` green), merge it.
3. Actions > Publish > Run workflow from `main`. Approver check before approving `npm-publish` (within 24 h, the artifact retention): note the run's commit (`<sha>`), then `git fetch --tags && git log --oneline v<previous>..<sha>` must show only the PRs you merged since the last release, and `git diff v<previous>..<sha>` must hold nothing you did not review. Then approve.
   An empty changeset (`pnpm changeset --empty`, used by PRs with no release impact) has no release in its front matter. `release-pr.yml` opens no PR for it alone (the action skips "all changesets are empty") and `publish.mjs` does not count it as pending, so it does not block a publish; it stays in `.changeset/` until the next Version Packages PR consumes it with the real changesets. A changeset whose front matter cannot be parsed strictly counts as pending (fail closed).
4. Check provenance and the dist-tag on npmjs.com (`latest` = this version on all four packages), the `v<version>` tag and the GitHub release (a prerelease for an alpha). Workflow releases publish with `--tag latest` (`DIST_TAG` in `scripts/publish.mjs`) because trusted publishing (OIDC) authorizes `npm publish` only, not `npm dist-tag`; while every version is an alpha, the newest one is the right `latest`. The `alpha` dist-tag stays at `1.0.0-alpha.1` (the last version published with it).

### Version Packages PR has no CI until reopened

`release-pr.yml` uses the default `GITHUB_TOKEN`, so GitHub does not trigger `pull_request` workflows on that PR (owner decision: no PAT, no GitHub App). The `main` ruleset's required checks then block the merge until you close and reopen it (step 6.2), which runs the full CI and the `version-pr` check. `publish.yml` runs the full gate again before publishing.

### Partial publish failure

If `publish` fails midway (network, one package rejected), already-published versions stay. Re-run `publish.yml` (Run workflow again): it skips versions already on npm (when their registry integrity matches the new run's tarball) and publishes the rest. After 24 h the artifact is gone, so a re-run of only the failed job fails; start a new run. `pnpm pack` is reproducible from the same commit and toolchain; if a new run's tarball differs from what is on npm ("different contents"), do not force it: compare `npm view <pkg>@<version> dist.integrity` and the unpacked contents by hand and find out why before going further.

`publish.mjs` rechecks the registry (`npm view <pkg>@<version> version --prefer-online`, then its `dist.integrity`) after any publish error and treats a version that is now there with this tarball's bytes as published, so a publish that landed but errored client-side (timeout) is not a failure. If a re-run still stops on a conflict (E403 / EPUBLISHCONFLICT, "cannot publish over the previously published versions"), the registry read may be lagging: wait a minute and re-run.

## 7. Leaving pre mode (`1.0.0`)

`publish.mjs` already accepts it: with `.changeset/pre.json` in pre mode it publishes only `1.0.0-alpha.N`; without the file, only a stable `X.Y.Z`. Between the two PRs below it refuses to publish.

If you want one more alpha first, release it (section 6) before step 1: once step 1 is merged, the next version is `1.0.0`.

1. Open a PR that ends the alpha:
   - `pnpm changeset pre exit` (sets `"mode": "exit"` in `.changeset/pre.json`).
   - Edit `.changeset/pre/*.md`: Changesets repeats those texts in the `1.0.0` changelog. Rewrite "First alpha of the v1 revamp" (`v1-revamp.md`) and delete the files that only make sense between alphas, but always keep that one: with no changeset left, no Version Packages PR opens. The pending `.changeset/*.md` are repeated too.
   - Remove the alpha notices, which npm would show on `1.0.0`: the status line of `README.md` and of the four package READMEs, the skill install command in `README.md` (pin `v1.0.0`), the supported versions in `SECURITY.md`, and the versions in `.changeset/README.md`, `CLAUDE.md` and the first paragraph of this file.
2. Merge it to `main`. The Version Packages PR now brings `1.0.0` and deletes `.changeset/pre.json` and every `.changeset/pre/*.md`. `Version Packages PR shape` accepts that only when `pre.json` on `main` already says `"mode": "exit"`, so never run `pre exit` inside the Version Packages PR.
3. Continue as in section 6 from step 2: close and reopen that PR, review it (all four packages at `1.0.0`), merge it, run `publish.yml`, check it before approving.
4. Check that `latest` is `1.0.0` on all four packages and that the GitHub release is not marked as a prerelease.

## 8. After `1.0.0`

Releases follow section 6. The changesets decide the version, and what needs a `major` is in the README ("Versioning").

Prereleases are refused on purpose: `1.1.0-alpha.0` published with `--tag latest` would replace the stable version for everyone who installs without a version. To publish one, first change `scripts/publish.mjs` in a PR: accept the version in `ALPHA_LINE` and give it its own dist-tag (`alpha` or `next`) instead of `DIST_TAG`, with the tests in `scripts/publish.test.mjs` and `scripts/publish.cli.test.mjs`. Then `pnpm changeset pre enter alpha` (or `next`) starts the prerelease line, and `pnpm changeset pre exit` ends it as in section 7.
