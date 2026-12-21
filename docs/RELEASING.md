# Releasing

Owner runbook for `@mik3dev/auth-crypto`, `@mik3dev/auth-password`, `@mik3dev/auth-envelope` and `@mik3dev/nestjs-auth`. The four packages are one Changesets `fixed` group (`1.0.0-alpha.N`, pre mode tag `alpha`) and always move together.

**Nothing publishes on merge, push, tag, schedule or bot.** The only publish path is `.github/workflows/publish.yml`, started by hand (`workflow_dispatch`) from `main` and approved in the `npm-publish` environment. No npm token exists anywhere: npm trusted publishing (OIDC) only.

## How the workflows fit

- `release-pr.yml` (push to `main`): the Changesets action opens or updates the "Version Packages" PR (versions + CHANGELOGs). It never publishes.
- `publish.yml` (`workflow_dispatch`, `main` only), three jobs:
  1. `gate` (no `id-token`): `pnpm install`, `node scripts/publish.mjs --dry-run`, lint, typecheck, test, test:scripts, `check-workflows`, build, `check:package` x4, test:compat, audit, then `node scripts/publish.mjs --pack-only`. It uploads the four tarballs and `release-plan.json` as the `release-tarballs` artifact (**retention 1 day**: a publish re-run after 24 h needs a full re-run of the workflow, not just the failed job).
  2. `publish` (environment `npm-publish`, `id-token: write`): no install, no build, no cache. It downloads the artifact, verifies the plan against the checkout and each tarball's sha256, asserts npm >= 11.5.1 (Node 24's bundled npm), and runs `npm publish <tgz> --provenance --access public --tag alpha` per tarball in `PUBLISH_ORDER` (auth-crypto, auth-password, auth-envelope, nestjs-auth). Versions already on npm are skipped. It refuses to run outside GitHub Actions or with a project `.npmrc`.
  3. `tag` (`contents: write`): creates the `v<version>` tag and a GitHub (pre)release from the CHANGELOG, unless the tag exists.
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
- Install the **Renovate** GitHub App on the repo. Once, outside the repo (heavy install, deliberately not a dependency): `npx --package renovate renovate-config-validator renovate.json` run from a checkout.

## 2. First publish by hand: `1.0.0-alpha.0`

Trusted publishing can only be configured on a package that exists, so the first version is published manually from current `main` (never by Changesets). No provenance on this one.

```bash
git switch main && git pull --ff-only
pnpm install --frozen-lockfile && pnpm build
# check each package packs with real (not workspace:) ranges
for d in auth-crypto auth-password auth-envelope nestjs-auth; do node scripts/check-pack.mjs packages/$d; done
npm login            # 2FA; interactive, by you
# pack and publish in PUBLISH_ORDER (auth-crypto, auth-password, auth-envelope, nestjs-auth)
for d in auth-crypto auth-password auth-envelope nestjs-auth; do
  (cd packages/$d && pnpm pack --pack-destination /tmp/release-alpha0)
done
for f in auth-crypto auth-password auth-envelope nestjs-auth; do
  npm publish /tmp/release-alpha0/mik3dev-$f-1.0.0-alpha.0.tgz --access public --tag alpha
done
npm logout
npm view @mik3dev/nestjs-auth dist-tags   # and the other three
```

Notes: use `pnpm pack` (it rewrites `workspace:` ranges; plain `npm pack` does not). Every publish uses `--tag alpha`; on a package's very first publish npm also points `latest` at it, which is expected (moving `latest` is part of step 7).

## 3. Trusted publishers, then the first workflow publish (within 2 days)

1. On npmjs.com, for each of the four packages: Settings > Trusted Publisher > GitHub Actions: repository `mik3dev/nestjs-authentication-module`, workflow `publish.yml`, environment `npm-publish`, allowed actions include **publish** (not only stage publish). (`npm trust` can do the same from the CLI; run it yourself, interactively.)
2. The config expires if no publish succeeds within 2 days: continue immediately.
3. Merge the "Version Packages" PR (it brings `1.0.0-alpha.1`). Its checks do not run, see "Version Packages PR" below.
4. Actions > Publish > Run workflow, branch `main`. Approve the `npm-publish` environment when asked. Check the run: gate green, publish, tag.
5. Verify on npmjs.com: provenance badge on each package at `1.0.0-alpha.1`, dist-tag `alpha`.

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
4. Check provenance and the dist-tag on npmjs.com, the `v<version>` tag and the GitHub prerelease.

### Version Packages PR has no CI

`release-pr.yml` uses the default `GITHUB_TOKEN`, so GitHub does not trigger `pull_request` workflows on that PR (owner decision: no PAT, no GitHub App). It only changes versions and CHANGELOGs, and `publish.yml` runs the full gate before publishing. If you want checks on it (or add required checks to `main` later): close and reopen the PR.

### Partial publish failure

If `publish` fails midway (network, one package rejected), already-published versions stay. Re-run `publish.yml` (Run workflow again): it skips versions already on npm and publishes the rest. After 24 h the artifact is gone, so a re-run of only the failed job fails; start a new run.

## 7. Leaving pre mode (`1.0.0`)

When you decide to go stable:

1. `pnpm changeset pre exit`, commit; the next Version Packages PR produces `1.0.0`.
2. In `scripts/publish.mjs`: change `DIST_TAG` from `alpha` (to `latest`, or drop `--tag`), and update whatever pins `alpha`: the publish-args assertions in `scripts/publish.test.mjs` and the alpha checks in `scripts/check-workflows.mjs` (and its test). `publish.mjs` fails closed outside pre mode until you do (the `1.0.0-alpha.N` and `pre.json` guards), so adjust those guards in the same change.
3. Merge the Version Packages PR, run `publish.yml`.
4. Move `latest` deliberately if needed: `npm dist-tag add @mik3dev/<pkg>@1.0.0 latest` for each package (run by you), and update the README install lines from `@alpha`.
