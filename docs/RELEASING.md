# Releasing

Owner runbook for `@mik3dev/auth-crypto`, `@mik3dev/auth-password`, `@mik3dev/auth-envelope` and `@mik3dev/nestjs-auth`. The four packages are one Changesets `fixed` group (`1.0.0-alpha.N`, pre mode tag `alpha`) and always move together.

**Nothing publishes on merge, push, tag, schedule or bot.** The only publish path is `.github/workflows/publish.yml`, started by hand (`workflow_dispatch`) from `main` and approved in the `npm-publish` environment. No npm token exists anywhere: npm trusted publishing (OIDC) only.

## How the workflows fit

- `release-pr.yml` (push to `main`): the Changesets action opens or updates the "Version Packages" PR (versions + CHANGELOGs). It never publishes.
- `publish.yml` (`workflow_dispatch`, `main` only), three jobs:
  1. `gate` (no `id-token`): `pnpm install`, `node scripts/publish.mjs --dry-run`, lint, typecheck, test, test:scripts, `check-workflows`, build, `check:package` x4, test:compat, audit, then `node scripts/publish.mjs --pack-only`. It uploads the four tarballs and `release-plan.json` as the `release-tarballs` artifact (**retention 1 day**: a publish re-run after 24 h needs a full re-run of the workflow, not just the failed job).
  2. `publish` (environment `npm-publish`, `id-token: write`): no install, no build, no cache. It downloads the artifact, verifies the plan against the checkout and each tarball's sha256, asserts npm >= 11.5.1 (Node 24's bundled npm), and runs `npm publish <tgz> --provenance --access public --tag alpha` per tarball in `PUBLISH_ORDER` (auth-crypto, auth-password, auth-envelope, nestjs-auth). Versions already on npm are skipped. It refuses to run outside GitHub Actions or with a project `.npmrc`.
  3. `tag` (`contents: write`): creates the `v<version>` tag and a GitHub (pre)release whose body is the four packages' CHANGELOG sections of that version (each under a `## <package>` heading, publish order, dependency-only sections included), unless the tag exists.
- `docs.yml`: TypeDoc build on every PR; deploy to Pages on push to `main`. `codeql.yml`: CodeQL on PR, `main` and weekly.

### The real fences

`workflow_dispatch` runs the workflow file of the ref you choose, so the `if: github.ref == 'refs/heads/main'` checks in the file are not a security boundary (a branch can edit them). What protects publishing:

1. The `npm-publish` environment: deployment branches = `main` only, plus a required reviewer (you).
2. The npm trusted-publisher binding on each package: repository `mik3dev/nestjs-authentication-module`, workflow `publish.yml`, environment `npm-publish`.
3. Trusted publishing must allow direct **publish** (npm "Allowed actions"), not only stage publish; otherwise `npm publish` from the workflow is refused.
4. A trusted-publisher config expires if no publish succeeds with it within 2 days of creating it (see step 3).

## 1. Repo settings (GitHub)

- Settings > Environments: create `npm-publish`; required reviewer = you; deployment branches = **selected branches: `main` only**.
- Settings > Pages: source **GitHub Actions**. Check the auto-created `github-pages` environment allows `main` (deployment branch rule). Site: <https://mik3dev.github.io/nestjs-authentication-module/>.
- Settings > Code security: enable **private vulnerability reporting** (SECURITY.md links to it) and **code scanning** with CodeQL **default setup OFF** (the repo has its own `codeql.yml`; both on would conflict).
- Settings > Actions > General: enable **Allow GitHub Actions to create and approve pull requests** (needed by `release-pr.yml`).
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

Notes: use `pnpm pack` (it rewrites `workspace:` ranges; plain `npm pack` does not). Every publish uses `--tag alpha`, but npm may still set `latest` on a package's first publish: check with `npm view <pkg> dist-tags`. If `latest` exists, it points at this provenance-less alpha.0; after step 3 move it to the newest workflow-published alpha for all four packages (`npm dist-tag add @mik3dev/<pkg>@<version> latest`) and repeat after each alpha release until you leave pre mode (steps 6 and 7).

## 3. Trusted publishers, then the first workflow publish (within 2 days)

1. Before creating trusted publishers, merge the "Version Packages" PR (it brings `1.0.0-alpha.1`; its checks do not run, see below), pull `main` and run `pnpm release` (dry run: guards + versions). This protects the 2-day window: fix any failure first.
2. Then, for each of the four packages, either on npmjs.com (Settings > Trusted Publisher > GitHub Actions: repository `mik3dev/nestjs-authentication-module`, workflow `publish.yml`, environment `npm-publish`, allowed actions include **publish**) or with the CLI, run by you interactively (needs a recent npm that has `npm trust`, check `npm help trust`, account 2FA and an existing package):
   `npm trust github @mik3dev/<pkg> --repo mik3dev/nestjs-authentication-module --file publish.yml --env npm-publish --allow-publish`
   Without `--allow-publish`, newer configs are stage-only and the workflow's `npm publish` is refused. Check the flags with `npm help trust`.
3. The config expires if no publish succeeds within 2 days: continue immediately.
4. Actions > Publish > Run workflow, branch `main`. Approve the `npm-publish` environment when asked. Check the run: gate green, publish, tag.
5. Verify on npmjs.com: provenance badge on each package at `1.0.0-alpha.1`, dist-tag `alpha`. If `latest` is set (step 2 notes), move it to `1.0.0-alpha.1` for all four packages.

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
2. `release-pr.yml` keeps the "Version Packages" PR current. Review it (all four packages on one `1.0.0-alpha.N`), merge it.
3. Actions > Publish > Run workflow from `main`, approve `npm-publish`.
   An empty changeset (`pnpm changeset --empty`, used by PRs with no release impact) is still a pending `.changeset/*.md`: if one lands after the last release, `release-pr.yml` opens a "Version Packages" PR that bumps nothing (it only moves the consumed file under `.changeset/pre/`), and `publish.yml` refuses ("pending changesets") until you merge it. Merge that PR, then publish. Verified with `changeset version` in pre mode: no version or CHANGELOG change.
4. Check provenance and the dist-tag on npmjs.com, the `v<version>` tag and the GitHub prerelease. If `latest` exists, move it to this version for all four packages (`npm dist-tag add @mik3dev/<pkg>@<version> latest`).

### Version Packages PR has no CI

`release-pr.yml` uses the default `GITHUB_TOKEN`, so GitHub does not trigger `pull_request` workflows on that PR (owner decision: no PAT, no GitHub App). It only changes versions and CHANGELOGs, and `publish.yml` runs the full gate before publishing. If you want checks on it (or add required checks to `main` later): close and reopen the PR.

### Partial publish failure

If `publish` fails midway (network, one package rejected), already-published versions stay. Re-run `publish.yml` (Run workflow again): it skips versions already on npm and publishes the rest. After 24 h the artifact is gone, so a re-run of only the failed job fails; start a new run.

`publish.mjs` rechecks the registry (`npm view <pkg>@<version> version --prefer-online`) after any publish error and treats a version that is now there as published, so a publish that landed but errored client-side (timeout) is not a failure. If a re-run still stops on a conflict (E403 / EPUBLISHCONFLICT, "cannot publish over the previously published versions"), the registry read may be lagging: wait a minute and re-run.

## 7. Leaving pre mode (`1.0.0`)

When you decide to go stable:

1. `pnpm changeset pre exit`, commit; the next Version Packages PR produces `1.0.0`.
2. In `scripts/publish.mjs`: change `DIST_TAG` from `alpha` (to `latest`, or drop `--tag`), and update whatever pins `alpha`: the `publishArgs` assertion in `scripts/publish.test.mjs` (`check-workflows` pins none). `publish.mjs` fails closed outside pre mode (the `pre.json` and `1.0.0-alpha.N` version-line guards), so adjust those guards in the same change.
3. Merge the Version Packages PR, run `publish.yml`.
4. Move `latest` deliberately if needed: `npm dist-tag add @mik3dev/<pkg>@1.0.0 latest` for each package (run by you), and update the README install lines from `@alpha`.
