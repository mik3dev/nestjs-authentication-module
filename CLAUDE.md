# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

pnpm monorepo for `@mik3dev/nestjs-auth` (alpha, renamed from `nestjs-authentication-module`): JWT auth for NestJS 11 **and** 12. The design and roadmap live in `docs/specs/2026-12-13-revamp-design.md`, and the per-phase plans are in `docs/superpowers/plans/`. Phases 1 and 1.5 are done. Phase 2 (jose, KeyStore, Ed25519 default, kid rotation, unique strategy names) is next.

## Commands

Node 24 for development (`.nvmrc`; runtime floor `>=22.12.0`). A fresh shell may run another Node: `source ~/.nvm/nvm.sh && nvm use 24`.

```bash
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test   # also run by the husky pre-commit hook
pnpm build                                  # tsdown dual ESM/CJS build -> packages/nestjs-auth/dist
pnpm --filter @mik3dev/nestjs-auth check:package   # publint + attw + every dist import is a declared dep
pnpm test:compat                            # real Nest 11 (CJS) and Nest 12 (ESM) apps against the built dist; build first
pnpm audit --prod --audit-level high        # blocking in CI

# single test file / test name (from packages/nestjs-auth)
npx vitest run jwks-key-resolver
npx vitest run strategies.spec -t "rejects a token without exp"
```

Coverage thresholds are 80% on every metric (`vitest.config.ts`). The `ERROR [JwksController] ... DECODER routines::unsupported` line in test output is expected: it comes from a test that feeds the controller an invalid PEM.

## Architecture (packages/nestjs-auth/src)

There are two dynamic modules, and both use the same internal pattern:
- `AuthenticationModule` is the **issuer**. It signs tokens (`AuthenticationService.signAccessToken` / `signRefreshToken`) and serves `GET /.well-known/jwks.json`.
- `AuthenticationClientModule` is the **resource server**. It only validates tokens, using a local `publicKey` or a remote `jwksUrl`.

How the modules are built:
- `register` / `registerAsync` resolve the options into **one** provider (DI tokens are in `tokens.ts`). For `registerAsync`, that means the user's factory runs once. A `build()` then wires everything else from that provider.
- `JwtService` is created by hand by a factory provider. `JwtModule` is deliberately not used.
- Options are validated at boot by `options.validation.ts`, which fails closed and never prints key material. Each strategy also re-validates its options in its constructor, because the strategy classes are exported.

Token rules (security-critical, keep consistent across files):
- `strategies/claims.ts` requires `sub` + `exp` and a `token_use` rule. `JwtStrategy` requires `access`, `RefreshStrategy` (body field `refresh_token`) requires `refresh`, and `JwtClientStrategy` requires `access`. With `allowMissingTokenUse`, `JwtClientStrategy` instead accepts anything that is not `refresh`.
- `AuthenticationService` strips the caller's `iss/aud/exp/iat/nbf/token_use` and sets them itself.
- Algorithm is RS256 only, with RSA keys of at least 2048 bits and the static kid `auth-key-1` (`jwks.service.ts`, until the phase 2 KeyStore).
- `strategies/jwks-key-resolver.ts` replaces jwks-rsa's cache and rate limiter, which unknown-kid floods could exhaust. It caches the whole key set, refreshes it at most once per 30 s, refreshes stale-while-revalidate after 10 min, and keeps the stale keys if a refresh fails. jwks-rsa is used only to fetch (`cache:false, rateLimit:false`).
- `jwks.controller.ts` converts PEM to JWK with `node:crypto` and emits only `kty,n,e,kid,use,alg`. The result is memoized and sent with `Cache-Control: public, max-age=300`.

Known limitation: every module registers its Passport strategy as `'jwt'`, so the issuer and client modules cannot coexist in one app (fix planned for phase 2). The integration spec works around this.

## Testing conventions

- Strategy tests run **real passport-jwt** through `__fixtures__/passport.ts` (`runStrategy`, `rejected`). Don't mock `PassportStrategy`.
- Keys are generated at runtime (`__fixtures__/keys.ts`). Never commit or print key material.
- `auth.integration.spec.ts` boots real Nest apps with supertest, including a resource server that validates against the issuer's live JWKS over http (`allowInsecureJwksUrl: true`).
- `tests/compat-nest11` installs the lib as an injected copy. `tests/compat-nest12` ends up symlinked under pnpm 12. That is why `scripts/check-dist-imports.mjs` and the same-`@nestjs/core` realpath assertions exist.

## Toolchain gotchas

- TS 6 with `isolatedModules` + decorator metadata: a type used in a decorated signature must be imported with `import type` (error TS1272). Vitest uses unplugin-swc so `design:paramtypes` is emitted.
- tsdown config is `tsdown.config.mjs`, run with `--config-loader native`. ESM output is `.mjs`/`.d.mts` and the exports map matches that.
- pnpm security settings in `pnpm-workspace.yaml`:
  - `minimumReleaseAge: 10080` (7 days): too-new versions fail to resolve, so pin to an older range.
  - `trustPolicy: no-downgrade`
  - `blockExoticSubdeps`
  - `strictDepBuilds` (`@swc/core` build denied)
- Peer ranges are `^11.0.0 || ^12.0.0`. Keep anything Nest-specific compatible with both.

## Repo rules

- Never push to `main` and never force-push. Work on a branch and merge through a PR, which needs human approval.
- Commits use conventional commits (`feat|fix|refactor|docs|test|chore|perf|ci: ...`). The pre-commit hook must pass; `--no-verify` is blocked.
- The GitHub repo is `mik3dev/nestjs-authentication-module`. If the active `gh` account lacks access, prefix commands with `GH_TOKEN=$(gh auth token --user mik3dev)`.
