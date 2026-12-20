# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

pnpm monorepo for `@mik3dev/nestjs-auth` (alpha, renamed from `nestjs-authentication-module`): JWT auth for NestJS 11 **and** 12. The design and roadmap live in `docs/specs/2026-12-13-revamp-design.md`, and the per-phase plans are in `docs/superpowers/plans/`. Phases 1, 1.5, 2, 3, 4, 5 and 6a (jose, KeyStore, Ed25519 default, kid rotation, native guards, `typ` separation, opaque rotating refresh tokens, revocation, Nest DX: default-on global guard, `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`, cookie extractor with CSRF, `validateUser`, `@CurrentUser` over HTTP / GraphQL / socket.io; phase 5: `@mik3dev/auth-password`, native argon2id hashing, policy, HIBP, generators; phase 6a: ML-DSA-65 opt-in signing, accepted by default when verifying) are done.

## Commands

Node 24 for development (`.nvmrc`; runtime floor `>=22.12.0`). A fresh shell may run another Node: `source ~/.nvm/nvm.sh && nvm use 24`.

```bash
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test   # also run by the husky pre-commit hook
pnpm build                                  # tsdown dual ESM/CJS build of both packages -> packages/*/dist
pnpm --filter @mik3dev/auth-crypto check:package   # publint + attw + every dist import is a declared dep
pnpm --filter @mik3dev/nestjs-auth check:package   # same, for the Nest package
pnpm --filter @mik3dev/auth-password check:package  # same, for the password package
pnpm test:compat                            # real Nest 11 (CJS) and Nest 12 (ESM) apps against the built dist; build first
pnpm audit --prod --audit-level high        # blocking in CI

# single test file / test name (from the package dir)
npx vitest run remote-jwks                    # in packages/auth-crypto
npx vitest run guards.spec -t "rejects a token without exp"
```

Coverage thresholds are 80% on every metric (`vitest.config.ts` in each package). Run `check:package` for all three packages (`@mik3dev/auth-crypto`, `@mik3dev/nestjs-auth`, `@mik3dev/auth-password`).

## Architecture (packages/)

Three packages:
- `auth-crypto` is framework-agnostic and the only place that touches `jose` (its only runtime dependency). It has `importKey`, `StaticKeyStore` / `MemoryKeyStore`, `signJwt` / `verifyJwt`, the key resolvers, `toPublicJwks` and `RemoteJwks`.
- `auth-password` is framework-agnostic, has **no runtime dependencies** and needs Node >= 24.7.0 (`engines`; `crypto.argon2`, stability 1). It does not depend on the other packages. See "Password package" below.
- `nestjs-auth/src` has two dynamic modules, both built the same way:
  - `AuthenticationModule` is the **issuer**. It issues sessions (`AuthenticationService.issueSession` / `refreshSession` / `revokeSession` / `revokeAllSessions` / `revokeAccessToken`) and serves `GET /.well-known/jwks.json`.
  - `AuthenticationClientModule` is the **resource server**. It only validates tokens, using local `keys` or a remote `jwksUrl`.

How the modules are built:
- Both modules are `global: true` (like the Passport strategies they replaced), so guards work in feature modules that do not import them. There is no toggle.
- `register` / `registerAsync` resolve the options into **one** provider (DI tokens are in `tokens.ts`). For `registerAsync`, that means the user's factory runs once. A `build()` then wires everything else from that provider.
- There is no Passport, `@nestjs/jwt` or jwks-rsa. Native guards (`JwtAuthGuard`, `JwtClientAuthGuard`) use a `TokenVerifier` (`verification/`) that is its own provider token per guard (issuer access, client access), so both modules can live in one app.
- Options are validated at boot by `options.validation.ts` (shape) and by auth-crypto (keys), which fail closed and never print key material.
- auth-crypto is resolved from source in dev through tsconfig `paths` + the Vitest alias. tsdown keeps it `external`, and `check:package` verifies every dist import is a declared dep.

Password package (`packages/auth-password/src`, security-critical):
- `crypto.argon2` is touched only in `argon2.ts` (async callback form, never `argon2Sync` in `src/`; `assertArgon2Available` throws `@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)`). Every call goes through one FIFO semaphore (`maxConcurrency`, default `min(availableParallelism, UV_THREADPOOL_SIZE - 1)` >= 1, 1-256; keeps a libuv thread for fs/dns).
- Hashes are PHC strings (`phc.ts`): strict parse of argon2id v=19 only, canonical re-format, no extra or reordered params. A stored hash is capped at m <= max(memoryKiB, maxStoredMemoryKiB (default 262144, 19456-1048576)) and t <= max(passes, maxStoredPasses (default 16, 2-64)), so a tampered row cannot force a huge allocation. `verify` never throws on a bad hash: malformed, over-ceiling, or unknown pepper id all run a dummy argon2 and return `false`.
- Pepper: `peppers` option (`id` `[A-Za-z0-9_-]{1,32}`, secret >= 32 bytes, one `current`), message = HMAC-SHA-256(secret, NFKC password), recorded as `pv=<id>`. A hash without `pv` is refused when peppers are configured unless `allowUnpepperedHashes` (migration only). `needsRehash` is true for weaker params, a salt < 16 or tag < 32 bytes, or a `pv` that is not the current id.
- Passwords: NFKC, non-empty, well-formed (lone surrogates rejected: they would encode as U+FFFD and collide; `checkPassword` treats them like non-string input), <= 1024 UTF-8 bytes after NFKC. Defaults m 19456 / t 2 / p 1; bounds m 19456-1048576, t 2-64, p 1-16. Every factory rejects unknown option keys (own string and symbol keys, even set to `undefined`) with a constant message; errors never contain the password, pepper, hash or option values.
- HIBP (`hibp.ts`) is k-anonymity (5-char SHA-1 prefix, `Add-Padding`, no redirects, 1 MiB cap, strict line parse) and **fail-open** by default (`failClosed` opt-in); `onError` gets a generic error, never the password, hash or prefix. A lone-surrogate input is invalid (no request; fail-open false + `onError`, fail-closed throws). Policy is length only (no composition rules), `maxLength` 64-1024. Generator alphabets must be well-formed, NFKC-stable per symbol, >= 2 unique.
- `eff-wordlist.ts` is a newline-separated **template literal** split at load, not a string array: `scripts/check-dist-imports.mjs` regex-scans dist for quoted `from` / `import` specifiers and false-positives on quoted words like "from" and "import" in an array. EFF large wordlist is CC BY 3.0 US (`NOTICE`).

Token rules (security-critical, keep consistent across files):
- `verification/claims.ts` + the `typ` rule (`TypRule` in auth-crypto): strict (default) requires header `typ: at+jwt` and `sub` (non-empty), `exp`, `iat` and `jti`. `allowGenericTyp` (client only) accepts `typ` `at+jwt`, `JWT` or missing (a present non-string `typ` is a mismatch) with `iat` / `jti` optional (type-checked if present). Any other `typ` is always rejected, and generic mode requires a present `token_use` to be `'access'` (`'id'`, `'refresh'`, anything else is rejected; absent passes, so configure `audience`). Removed options fail boot: client `allowMissingTokenUse` (use `allowGenericTyp`), issuer `allowGenericTyp` (client-only), even when set to `undefined`. Access tokens use RFC 9068 `typ`/`jti` but no `client_id`. There is no refresh guard and no refresh JWT.
- `AuthenticationService` drops the caller's `iss/aud/sub/exp/iat/nbf/jti/amr/auth_time/scope/roles/token_use` (`RESERVED_CLAIMS`; `token_use` and `nbf` are reserved, never set) and sets the rest itself. Claims must be JSON values (depth <= 32, <= 4 KiB UTF-8 JSON after reserved names are dropped) else `Error('invalid claims')`. Access TTL is capped by the remaining `sessionMaxAge`; refresh with < 1 s left to the deadline is 401. Session data is frozen at login (`revokeAllSessions` after role or password changes).
- Refresh tokens (`sessions/`): opaque, 32 random bytes base64url (43 chars), stored only as SHA-256 hex via `RefreshTokenStore` (`save`/`consume`/`revokeFamily`/`revokeSubject`; `consume` MUST be atomic per hash). Each refresh consumes the token and saves a successor in the same family (sliding `refreshTokenExpiresIn`, capped by `sessionMaxAge`). A reused token revokes the family and logs warn `Refresh token reuse detected`. `refreshSession` fetches the signing key before consuming; token failures are one 401, store/key-store errors propagate (not 401), and a failure after consume burns the token.
- `MemoryRefreshTokenStore` / `MemoryTokenRevocationStore` are single-process; the issuer warns at boot when `refreshTokenStore` is defaulted. Memory stores prune at most once per 60 s (driven by the `now` passed in; a backward clock step prunes and resets the schedule; `markRevoked` treats a record as live only if it expires after the latest `now` seen by consume, best effort since revoke takes no clock). Consumed refresh records become slim markers (no session data) kept until max(expiresAt, consumedAt + 5 min); `revokeSubject` catches an in-flight successor. A revoked family's tombstone lives until its latest known expiry or its latest consume + 5 min (fixed in-flight grace: a successor save stalled longer on a revoked family is stored live), whichever is later; only a revoke with no known consume stays pending (Infinity) until a save.
- Revocation: access tokens live until `exp` unless `revocationStore` is set and `revokeAccessToken(payload)` is called (needs `jti` + finite `exp`; denied until `exp` + 300 s, `MAX_CLOCK_TOLERANCE_SEC`). `TokenVerifier` checks the store by `jti` after claims, fails closed (401) and logs a throttled warn `Revocation check failed`. Refresh tokens are unaffected by `revokeAccessToken`.
- `AUTH_CLOCK` (`tokens.ts`, not exported) is the issuer's epoch-ms clock; tests override it to drive expiry and rotation.
- Access iat/exp come from AUTH_CLOCK via signJwt issuedAt (whole-second expiresIn), so exp*1000 <= familyExpiresAt; memory stores treat a non-finite now as invalid (consume) / revoked (isRevoked), skip pruning for it, and revoke() rejects a non-finite expiresAt.
- Algorithm allow-list: `Ed25519` (default), `ES256`, `ES384`, `PS256`, `RS256`, `ML-DSA-65` (opt-in, accepted by default on verify; needs Node >= 24.7.0 with OpenSSL >= 3.5, else `KeyError('ML-DSA-65 requires Node >= 24.7.0')`; tokens ~4.5 KB so the issuer warns on a cookie extractor). Never `none`, `HS*`, `EdDSA`. A key is only used with the alg it was imported for. RSA < 2048 is refused, 2048-3071 warns.
- `kid` is the RFC 7638 thumbprint of the public JWK unless `KeyInput.kid` or the JWK input's own `kid` is set (option wins; differing private/public JWK kids fail). It is always in the header. Duplicate kids, and one key under two kids (`duplicate key`), fail boot. Key states: `next` (published, not signing) -> `active` -> `retiring` (verify only, its privateKey is dropped); removal is revocation.
- `RemoteJwks` is https-only unless `allowInsecureUrl` (http only; the client's `allowInsecureJwksUrl` maps to it). It replaces any per-kid cache: it requires a `kid`, caches the whole set, fetches at most once per 30 s (cooldown), refreshes stale-while-revalidate after 10 min, and fails closed after 1 h without a successful refresh (`maxStaleMs`). Fetches time out (5 s), are capped (64 KiB) and refuse redirects. Keys without `alg` or `kid`, with `use` other than `sig`, with `key_ops` lacking `verify`, or with private members, are skipped. `onRefreshError` fires on cold-start failures too.
- Resolver failures: a resolver that throws gives a `TokenError` with cause `KeyResolutionError`, which `TokenVerifier` logs as a throttled warn `Key resolution failed` (once per 30 s per verifier, no details); a `RemoteJwks` with no usable set gives cause `JwksUnavailable`, reported only via `onRefreshError`. Both are 401.
- Guards (`guards/`): the global `GlobalAuthGuard` is always provided by both modules and is a no-op with `globalGuard: false`. Pipeline order (`runAuthPipeline`): marker (global guard skips a route whose `@UseClientAuth` / `@UseIssuerAuth` names the other module) → Public (ignored, even inherited, when the route has `@Roles` / `@Scopes` / `@RequireAmr` or a marker) → context (http / graphql `req` / ws handshake; rpc and others 401) → verify (extractor list) → CSRF (cookie extractor only; ws always) → `validateUser` → authorization (`@Roles` any, `@Scopes` all, `@RequireAmr` any; method overrides class, read from the verified payload) → setUser (`request.user` / `client.data.user`). 401 is `Unauthorized`, 403 is `Forbidden`, nothing says which check failed. Both modules with the global guard on fails at `app.init()` / `listen()` (`single-registration.ts`, not at `compile()`); a cookie extractor with CSRF and no `allowedOrigins` warns there too. Per-route guards (`JwtAuthGuard`, `JwtClientAuthGuard`) ignore `@Public()` and run the same pipeline, so do not stack them on a route the same module's global guard covers; client-token routes in a two-module app use `@UseClientAuth()` (`@UseIssuerAuth()` the reverse): marker metadata + the per-route guard; it combines with `@Roles` etc., throws with `@Public()` and with a different marker on the method / (inherited) class, and a global guard ignores its own-module marker. Auth decorators on a getter / setter / property / parameter throw `<decorator> can only decorate methods or classes`. On Nest 12 the global guard also covers socket.io message handlers (not `handleConnection`; stacking `@UseGuards` on a gateway while it is on runs the pipeline twice). Nest 11's `SocketModule` builds `GuardsContextCreator` without the app config, so no `APP_GUARD` runs on gateways there: Nest 11 gateways need `@UseGuards(JwtAuthGuard)` (pinned by `tests/fixtures/ws.cjs`); on Nest 11 with the global guard on, `onModuleInit` warns once per app naming gateways with a message handler that is neither `@Public()` nor behind `JwtAuthGuard` / `JwtClientAuthGuard` or a subclass (`boot-warnings.ts`; major read from `@nestjs/core/package.json`, unreadable warns too). Connected microservices (`connectMicroservice`) get no global guards on either major unless `inheritAppConfig: true`. DI tokens (`tokens.ts`) are all Symbols and not exported: guard config is a Symbol token holding only `extractors` + `validateUser` (never keys or stores). `GlobalAuthGuard` is internal. `@Public()` combined with `@Roles` / `@Scopes` / `@RequireAmr` (method, class or its methods, either order) throws at class load, also through inheritance (method decorator vs. inherited class metadata). GraphQL subscriptions (resolver info `operation.operation === 'subscription'`) are always denied unless `@Public()`. ws `@CurrentUser` is per message: setUser stores the user in a WeakMap keyed by the message payload (`getData()` / args[1], same object for guards and param decorators; primitive payload = no user), and readUser reads only that. `client.data.user` is the connection's last verified user (never deleted before verifying; a failure deletes it only if this library set it; `@Public` / disabled leave it). ws 401/403 are `WsException('Unauthorized' | 'Forbidden')` via a lazy `import('@nestjs/websockets')` (optional peer), else the HTTP exceptions. `validateUser` gets a frozen deep copy; `roles` / `scope` / `amr` are read as own properties; `@CurrentUser` is `undefined` in rpc. CSRF safe-method exemption needs every present `method` / `originalMethod` safe. Only `fromCookie` extractors passed directly (unwrapped) are CSRF-checked. Explicit `extractors` replace the http and ws defaults (`[fromBearerHeader]`, `[fromSocketIoHandshake]`).
- Both modules are `global: true` and must be registered once per application: a second registration of the same module class fails boot (`single-registration.ts`, via `ModulesContainer`, per app).
- `jwks.controller.ts` publishes `next` + `active` + `retiring` public JWKs (not memoized, so a rotation shows at once) with `Cache-Control: public, max-age=300`.
- Rotation runbook: the interval must exceed the client JWKS cache time (>= 15 min), or the `next` pre-publication is defeated.

## Testing conventions

- Guard tests run real `jose` signing/verification; token crafting helpers are in `__fixtures__/tokens.ts` (`signRaw`, `claims`). Don't mock jose.
- Keys are generated at runtime (`__fixtures__/keys.ts`). Never commit or print key material.
- `auth.integration.spec.ts` boots real Nest apps with supertest: a resource server validating against the issuer's live JWKS over http (`allowInsecureJwksUrl: true`), a `MemoryKeyStore` rotation with a fake clock (counting JWKS hits), ES256/RS256 interop and an unreachable `jwksUrl`.
- `tests/compat-nest11` installs the lib as an injected copy. `tests/compat-nest12` ends up symlinked under pnpm 12. That is why `scripts/check-dist-imports.mjs` and the same-`@nestjs/core` realpath assertions exist. Both run the shared `tests/fixtures` (Ed25519 issuer + client in one app).

## Toolchain gotchas

- TS 6 with `isolatedModules` + decorator metadata: a type used in a decorated signature must be imported with `import type` (error TS1272). Vitest uses unplugin-swc so `design:paramtypes` is emitted.
- tsdown config is `tsdown.config.mjs`, run with `--config-loader native`. ESM output is `.mjs`/`.d.mts` and the exports map matches that.
- pnpm security settings in `pnpm-workspace.yaml`:
  - `minimumReleaseAge: 10080` (7 days): too-new versions fail to resolve, so pin to an older range.
  - `trustPolicy: no-downgrade`
  - `blockExoticSubdeps`
  - `strictDepBuilds` (`@swc/core` build denied)
  - `autoInstallPeers: false`: peers are installed only where declared, so `vite` (vitest's peer) is a devDependency of both packages and the optional peer `@nestjs/websockets` is a devDependency of nestjs-auth only. `check-dist-imports.mjs` accepts an optional peer only as a dynamic `import()`. The compat apps also depend on `@nestjs/websockets` of their major.
- Node floors differ: the repo floor is `>=22.12.0`, but `auth-password` needs `>=24.7.0`. In CI the Node 22 matrix job skips its tests (`--filter "!@mik3dev/auth-password"`); the `runtime-floor` job runs the Nest compat floor on 22.12.0, then `tests/auth-password-floor` (ESM + CJS smoke, also run by `pnpm test:compat`) on 24.7.0.
- Peer ranges are `^11.0.0 || ^12.0.0`. Keep anything Nest-specific compatible with both.

## Repo rules

- Never push to `main` and never force-push. Work on a branch and merge through a PR, which needs human approval.
- Commits use conventional commits (`feat|fix|refactor|docs|test|chore|perf|ci: ...`). The pre-commit hook must pass; `--no-verify` is blocked.
- The GitHub repo is `mik3dev/nestjs-authentication-module`. If the active `gh` account lacks access, prefix commands with `GH_TOKEN=$(gh auth token --user mik3dev)`.
