# Contributing

Thanks for helping. This is a security-sensitive library, so changes are reviewed carefully. Please read [SECURITY.md](https://github.com/mik3dev/nestjs-authentication-module/blob/main/SECURITY.md) before reporting a vulnerability, and follow the [Code of Conduct](https://github.com/mik3dev/nestjs-authentication-module/blob/main/CODE_OF_CONDUCT.md).

## Prerequisites

- Node 24 for development (`.nvmrc`; the runtime floor of the libraries is `>=22.12.0`, and `auth-password` / `auth-envelope` need `>=24.7.0`).
- pnpm (the version is pinned by `packageManager` in `package.json`).

## Setup

```bash
nvm use 24
pnpm install --frozen-lockfile
```

## Commands

```bash
pnpm lint && pnpm typecheck && pnpm test   # also run by the husky pre-commit hook
pnpm test:scripts                           # node --test scripts/*.test.mjs
pnpm build                                  # tsdown dual ESM/CJS build of every package
pnpm --filter @mik3dev/auth-crypto check:package   # publint + attw + dist imports; same for
                                                    # @mik3dev/nestjs-auth, @mik3dev/auth-password, @mik3dev/auth-envelope
pnpm test:compat                            # real Nest 11 (CJS) and Nest 12 (ESM) apps; build first
pnpm test:examples                          # example apps and e2e in memory (builds first)
pnpm test:examples:pg                       # same against Postgres; needs DATABASE_URL (see examples/docker-compose.yml)
pnpm audit --prod --audit-level high        # blocking in CI
pnpm run docs                               # TypeDoc API site, zero warnings required
```

Coverage thresholds are 80% on every metric. Library changes need a `pnpm build` before running `examples/` or `tests/`.

## Commits and pull requests

- Work on a branch and open a pull request. Never push to `main`; merging needs human review.
- Conventional commits: `feat|fix|refactor|docs|test|chore|perf|ci: description`.
- The pre-commit hook must pass. Do not bypass it with `--no-verify`.

## Changesets

Releases are driven by [Changesets](https://github.com/changesets/changesets); the four packages are versioned together.

- Run `pnpm changeset` and commit the generated file when a PR changes published behavior.
- CI requires a changeset only when a PR changes `packages/*/src/**` or `packages/*/package.json` (specs, tests and fixtures excluded). Every other path passes the check: docs, tests, `examples/`, and also files that ship in the tarball, such as a package `README.md`, `NOTICE` or the tsdown config.
- When such a change alters what users get (a package README, `NOTICE`, the build output), add a changeset by hand (`pnpm changeset`) so the next release carries it; the check will not ask for one.
- `pnpm changeset --empty` records that a PR intentionally has no release impact. An empty changeset releases nothing: no "Version Packages" PR is opened for it alone and it does not block publishing; the next Version Packages PR consumes it with the real changesets (see `docs/RELEASING.md` §6).
- The release PR and Renovate PRs are exempt from the check. Renovate does not bump Node floors or peer ranges. When a Renovate PR changes a runtime dependency, the maintainer adds a changeset.
- Nothing is published by merging. Publishing is a manual, gated workflow run by the maintainer.

## Testing rules

- Write the test first and keep coverage at 80% or more.
- Do not mock `jose`: guard tests run real signing and verification (helpers in `__fixtures__/tokens.ts`).
- Generate keys at runtime (`__fixtures__/keys.ts`). Never commit or print key material, tokens or secrets; build secret-shaped fixtures by concatenation so scanners do not flag them.
- `node scripts/check-docs-hygiene.mjs` fails if tracked docs contain an email address (other than example addresses) or secret-looking text.

## Security-sensitive areas

Token verification, key handling, refresh-token rotation and revocation, password hashing and envelope encryption are security-critical. Keep errors constant (no keys, passwords or values in messages), fail closed, and do not widen the algorithm allow-list. If your change touches these, say so in the PR description.

## Code of conduct

Participation is governed by the [Code of Conduct](https://github.com/mik3dev/nestjs-authentication-module/blob/main/CODE_OF_CONDUCT.md).
