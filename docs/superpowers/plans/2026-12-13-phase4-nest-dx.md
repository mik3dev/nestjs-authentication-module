# Phase 4 — Nest DX Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A global, default-on `AuthGuard` with `@Public()`, `@Roles()`, `@Scopes()`, `@RequireAmr()`, a CSRF-checked cookie extractor, `validateUser`, and `@CurrentUser()` across HTTP, GraphQL and socket.io.

**Architecture:** Pure building blocks first (decorators + authorization check, cookie/socket.io extractors + CSRF check, context resolution + `@CurrentUser`), then one guard pipeline that composes them on top of a `TokenVerifier` that takes an extractor list, then module wiring (`APP_GUARD`, options, boot checks), then integration, compat and docs. Branch `feat/phase4-nest-dx`.

**Tech Stack:** TypeScript 6, NestJS 11/12 (`@nestjs/common`, `@nestjs/core` `Reflector`), Vitest + supertest, `node:test` compat apps.

**Spec:** `docs/superpowers/specs/2026-12-13-phase4-nest-dx-design.md` (binding; §2 anti-goals and §4 decided behaviour). Parent: `docs/specs/2026-12-13-revamp-design.md` §6.4.

## Global Constraints

- Peer ranges `^11.0.0 || ^12.0.0`; Node `>=22.12.0`. No new runtime dependencies; never import `@nestjs/graphql`, `@nestjs/websockets`, `socket.io`, `cookie-parser`, `@nestjs/platform-fastify` from `src` (non-test).
- No new dev dependencies: GraphQL, socket.io and Fastify paths are tested with hand-built `ExecutionContext` stubs and request objects.
- Responses: 401 is `UnauthorizedException('Unauthorized')`, 403 is `ForbiddenException('Forbidden')`. Nothing about which role/scope/amr/origin failed, in the response or in a per-request log.
- Header and cookie reads use own properties only (`Object.hasOwn`), like `fromBearerHeader`.
- Token charset for cookie and handshake values: the `fromBearerHeader` b64token charset `[A-Za-z0-9\-._~+/]+=*`.
- TS 6 `isolatedModules`: types in decorated signatures are `import type` (TS1272).
- Never print or commit key material or tokens. Commits: conventional, pre-commit hook must pass, never `--no-verify`, trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Every Bash call starts with `source ~/.nvm/nvm.sh && nvm use 24`.
- Coverage ≥ 80% per metric; `pnpm build`, both `check:package`, `pnpm test:compat` green at the end.

## Review Focus

1. Duplicate or comma-joined `Origin` header (`"https://a.test, https://b.test"`) or an `Origin` with a trailing slash/path must not match an allowed origin; an `allowedOrigins` entry with a path, trailing slash or wildcard throws at `fromCookie` creation. (Task 2)
2. A Fastify-shaped request (plain `headers` object, `method` string, no `cookies`) behaves exactly like Express for cookie extraction and the CSRF check. (Task 2)
3. Authorization decorators on a route with no guard at all (global guard off, no `@UseGuards`) protect nothing: the README says so in bold and the per-route guards evaluate them. (Task 4 test: per-route guard enforces `@Roles`; Task 6 docs)
4. A socket.io denial: the guard throws, the connection/message is refused; test asserts the guard rejects (throws) for a ws context without a token, and `client.data.user` stays unset. (Task 4)
5. `@Public()` on a class with `@Roles()` on one method: the whole class is public, the method too (`@Public()` wins). (Task 4)

---

### Task 1: Authorization decorators and check

**Files:**
- Create: `packages/nestjs-auth/src/decorators/public.decorator.ts`
- Create: `packages/nestjs-auth/src/decorators/authorization.decorators.ts`
- Create: `packages/nestjs-auth/src/guards/authorize.ts`
- Modify: `packages/nestjs-auth/src/decorators/index.ts`
- Test: `packages/nestjs-auth/src/decorators/authorization.spec.ts`

**Interfaces:**
- Produces:
  - `export const IS_PUBLIC_KEY = 'mik3dev:auth:public'`, `export const ROLES_KEY = 'mik3dev:auth:roles'`, `export const SCOPES_KEY = 'mik3dev:auth:scopes'`, `export const AMR_KEY = 'mik3dev:auth:amr'` (exported from `decorators/index.ts` is not required; guards import them from their files).
  - `export function Public(): CustomDecorator` (`SetMetadata(IS_PUBLIC_KEY, true)`).
  - `export function Roles(...roles: string[]): CustomDecorator`, `Scopes(...scopes: string[])`, `RequireAmr(...methods: string[])`; each throws `Error('<Name> needs at least one non-empty string')` (Name = `Roles` / `Scopes` / `RequireAmr`) for zero args, an empty string, or a non-string; `Scopes` also rejects a value containing whitespace.
  - `export interface Requirements { roles?: string[]; scopes?: string[]; amr?: string[] }`
  - `export function readRequirements(reflector: Reflector, context: ExecutionContext): Requirements` — `getAllAndOverride` on `[handler, class]` per key.
  - `export function isPublic(reflector: Reflector, context: ExecutionContext): boolean`
  - `export function isAuthorized(payload: JwtPayload, req: Requirements): boolean` — roles: any; scopes: all (split `payload.scope` on single spaces, ignore empty parts); amr: any; AND across kinds; a claim of the wrong type is not satisfied; no requirements = true.

- [ ] **Step 1: Write the failing tests** in `authorization.spec.ts`:
  - `Roles()`, `Roles('')`, `Roles(1 as never)`, `Scopes('a b')`, `RequireAmr()` throw with the exact messages above.
  - `isAuthorized({ roles: ['ops'] }, { roles: ['admin', 'ops'] })` → true; `{ roles: ['x'] }` → false; `{ roles: 'admin' }` (string) → false.
  - `isAuthorized({ scope: 'read:x write:x' }, { scopes: ['read:x', 'write:x'] })` → true; `{ scope: 'read:x' }` → false; `{ scope: ['read:x'] }` → false.
  - `isAuthorized({ amr: ['pwd', 'mfa'] }, { amr: ['mfa'] })` → true; `{ amr: ['pwd'] }` → false.
  - AND: `{ roles: ['admin'], amr: ['pwd'] }` with `{ roles: ['admin'], amr: ['mfa'] }` → false.
  - `isAuthorized({}, {})` → true.
  - With a real `Reflector` on a decorated class: handler `@Roles('a')` overrides class `@Roles('b')` (`readRequirements` → `{ roles: ['a'] }`); class `@Public()` makes `isPublic` true for every method.
- [ ] **Step 2: Run** `cd packages/nestjs-auth && npx vitest run authorization.spec` — Expected: FAIL (modules missing).
- [ ] **Step 3: Implement** the files above.
- [ ] **Step 4: Run** the same command — Expected: PASS.
- [ ] **Step 5: Commit** `feat(nestjs-auth): @Public, @Roles, @Scopes, @RequireAmr and the authorization check`

### Task 2: Cookie and socket.io extractors, CSRF check

**Files:**
- Modify: `packages/nestjs-auth/src/verification/extractors.ts`
- Create: `packages/nestjs-auth/src/verification/csrf.ts`
- Test: `packages/nestjs-auth/src/verification/extractors.spec.ts`, `packages/nestjs-auth/src/verification/csrf.spec.ts`

**Interfaces:**
- Consumes: existing `TokenExtractor = (request: unknown) => string | undefined`, `fromBearerHeader`.
- Produces:
  - `export interface CookieExtractorOptions { allowedOrigins?: string[]; csrf?: boolean }`
  - `export interface CookieExtractor extends TokenExtractor { readonly cookie: { readonly csrf: boolean; readonly allowedOrigins: readonly string[] } }` — the marker the guard uses to know a token is cookie-borne.
  - `export function fromCookie(name: string, options?: CookieExtractorOptions): CookieExtractor` — name must match RFC 6265 token chars `/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/` else `Error('invalid cookie name')`; each allowed origin must equal `new URL(o).origin` (so no path, no trailing slash, no wildcard, only `http:`/`https:`) else `Error('invalid allowed origin')`. Parses `headers.cookie` (string only; an array → no token), splits on `;`, trims, exact name match; zero or ≥ 2 cookies with that name → `undefined`; value must match the b64token charset. Ignores `request.cookies`.
  - `export function isCookieExtractor(e: TokenExtractor): e is CookieExtractor`
  - `export const fromSocketIoHandshake: TokenExtractor` — the "request" is a socket.io handshake: own `auth.token` string with the b64token charset; else falls back to `fromBearerHeader(handshake)`.
  - `csrf.ts`: `export function passesCsrf(request: unknown, cfg: CookieExtractor['cookie'], opts: { alwaysCheck: boolean }): boolean` — returns true when `cfg.csrf === false`; when `!alwaysCheck` and own `method` (uppercased) is `GET`/`HEAD`/`OPTIONS`; when own header `sec-fetch-site` === `'same-origin'`; when own header `origin` is a string exactly equal to one of `cfg.allowedOrigins`. Otherwise false (including `origin: 'null'`, missing both headers, non-string headers).

- [ ] **Step 1: Write the failing tests.**
  - `extractors.spec.ts`: `fromCookie('at')` reads `{ headers: { cookie: 'a=1; at=abc.def.ghi' } }` → `'abc.def.ghi'`; `'at=x; at=y'` → undefined; `'at=bad token'` → undefined; `cookie` as array → undefined; inherited `cookie` (`Object.create({ cookie: 'at=x' })` as headers) → undefined; `{ cookies: { at: 'x' }, headers: {} }` → undefined; `fromCookie('bad name')` throws `'invalid cookie name'`; `fromCookie('at', { allowedOrigins: ['https://a.test/'] })`, `['https://a.test/x']`, `['*']`, `['ftp://a.test']` throw `'invalid allowed origin'`; `isCookieExtractor(fromCookie('at'))` true, `isCookieExtractor(fromBearerHeader)` false; `fromSocketIoHandshake({ auth: { token: 'abc' }, headers: {} })` → `'abc'`; `({ auth: {}, headers: { authorization: 'Bearer xyz' } })` → `'xyz'`; `({ auth: { token: 'a b' }, headers: {} })` → undefined.
  - `csrf.spec.ts` matrix with `cfg = { csrf: true, allowedOrigins: ['https://app.test'] }`: GET with no headers → true; POST with `sec-fetch-site: same-origin` → true; POST `origin: https://app.test` → true; POST `origin: 'https://app.test, https://evil.test'` → false; POST `origin: 'https://app.test/'` → false; POST `origin: 'null'` → false; POST no headers → false; POST `sec-fetch-site: same-site` → false; `alwaysCheck: true` with GET and no headers → false; `cfg.csrf: false` POST no headers → true. A Fastify-shaped request (`{ method: 'POST', headers: { origin: 'https://app.test' } }`, no prototype getters) → true.
- [ ] **Step 2: Run** `npx vitest run extractors.spec csrf.spec` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `feat(nestjs-auth): fromCookie and fromSocketIoHandshake extractors, CSRF origin check`

### Task 3: Context resolution and `@CurrentUser`

**Files:**
- Create: `packages/nestjs-auth/src/guards/context.ts`
- Create: `packages/nestjs-auth/src/decorators/current-user.decorator.ts`
- Delete: `packages/nestjs-auth/src/decorators/get-user.decorator.ts`
- Modify: `packages/nestjs-auth/src/decorators/index.ts`, `packages/nestjs-auth/src/guards/jwt-client.guard.ts` (TSDoc mention), `packages/nestjs-auth/src/auth.integration.spec.ts` (switch to `CurrentUser`)
- Test: `packages/nestjs-auth/src/guards/context.spec.ts`

**Interfaces:**
- Produces:
  - `export interface AuthTarget { kind: 'http' | 'graphql' | 'ws'; request: unknown; setUser(user: unknown): void; csrfAlwaysCheck: boolean }` (`csrfAlwaysCheck` true only for `ws`).
  - `export function resolveTarget(context: ExecutionContext): AuthTarget | undefined` — `http`: `switchToHttp().getRequest()`, user on `request.user`; `graphql` (`getType<string>() === 'graphql'`): `getArgByIndex(2)?.req`, undefined if not an object; `ws`: client `switchToWs().getClient()`, request = `client.handshake`, user on `client.data.user` (create `client.data = {}` only if absent and the client is an object); anything else → undefined.
  - `export function readUser(context: ExecutionContext): unknown` — http/graphql `request.user`, ws `client.data?.user`, rpc `switchToRpc().getContext()?.user`; own properties only; else undefined.
  - `export const CurrentUser: (property?: string) => ParameterDecorator` via `createParamDecorator`, returning `readUser(ctx)` or its own property.

- [ ] **Step 1: Write the failing tests** in `context.spec.ts` with stub contexts (a small helper building `{ getType, switchToHttp, switchToWs, switchToRpc, getArgByIndex, getHandler, getClass }`): http stores on `request.user`; graphql reads `args[2].req` and stores there; graphql without `req` → undefined; ws uses `client.handshake` and stores on `client.data.user`, `csrfAlwaysCheck` true; `'rpc'` → undefined; `readUser` for rpc returns `getContext().user`; `readUser` ignores an inherited `user`. `CurrentUser` factory tested via Nest's `ROUTE_ARGS_METADATA` pattern (read the factory from metadata, as Nest docs show) returning the user and `user.sub`.
- [ ] **Step 2: Run** `npx vitest run context.spec` — Expected: FAIL.
- [ ] **Step 3: Implement**; remove `GetUser`, update `auth.integration.spec.ts` imports.
- [ ] **Step 4: Run** `npx vitest run` (whole package) — Expected: PASS.
- [ ] **Step 5: Commit** `feat(nestjs-auth)!: @CurrentUser across http, graphql, socket.io and rpc; remove @GetUser`

### Task 4: Verifier extractor list and the guard pipeline

**Files:**
- Modify: `packages/nestjs-auth/src/verification/token-verifier.ts`
- Create: `packages/nestjs-auth/src/guards/auth.guard.ts` (pipeline)
- Modify: `packages/nestjs-auth/src/guards/jwt.guard.ts`, `packages/nestjs-auth/src/guards/jwt-client.guard.ts`; delete `packages/nestjs-auth/src/guards/authenticate.ts`
- Modify: `packages/nestjs-auth/src/interfaces.ts` (types only: `validateUser`, `extractors`, `globalGuard` on both option interfaces; validation comes in Task 5)
- Test: `packages/nestjs-auth/src/guards/guards.spec.ts` (update + extend)

**Interfaces:**
- Consumes: Task 1 (`isPublic`, `readRequirements`, `isAuthorized`), Task 2 (`isCookieExtractor`, `passesCsrf`, `fromSocketIoHandshake`, `fromBearerHeader`), Task 3 (`resolveTarget`).
- Produces:
  - `TokenVerifier` no longer takes an extractor in its constructor; `verify(request: unknown, extractors: readonly TokenExtractor[]): Promise<{ payload: JwtPayload; extractor: TokenExtractor }>` (first extractor returning a string wins; none → 401). Revocation/log behaviour unchanged.
  - `export interface ExtractorSet { http: readonly TokenExtractor[]; ws: readonly TokenExtractor[] }` and `export function extractorSet(configured?: TokenExtractor[]): ExtractorSet` — unset: `{ http: [fromBearerHeader], ws: [fromSocketIoHandshake] }` (spec §4.5: the handshake extractor is a default for `ws` only); set: the configured list for both.
  - Option types: `globalGuard?: boolean`, `extractors?: TokenExtractor[]`, `validateUser?: (payload: JwtPayload, context: ExecutionContext) => unknown` on `AuthModuleOptions` and `AuthClientModuleOptions`. `TokenExtractor`, `fromBearerHeader`, `fromCookie`, `fromSocketIoHandshake`, `CookieExtractor`, `CookieExtractorOptions` exported from `index.ts`.
  - `export interface GuardConfig { verifier: TokenVerifier; extractors: ExtractorSet; validateUser?: AuthModuleOptions['validateUser']; honorPublic: boolean; enabled: boolean }`
  - `export async function runAuthPipeline(cfg: GuardConfig, reflector: Reflector, context: ExecutionContext): Promise<true>` — spec §4.1 order: `!enabled` → true; `honorPublic && isPublic` → true; `resolveTarget` undefined → 401; `verifier.verify(target.request, target.kind === 'ws' ? extractors.ws : extractors.http)` (401s propagate); cookie extractor and `!passesCsrf(target.request, extractor.cookie, { alwaysCheck: target.csrfAlwaysCheck })` → 403; `validateUser` (spec §4.3: object → user, `true` → payload, `null`/`undefined`/`false` → 401, other → `Error('validateUser must return an object, true, or a falsy value')`, throws propagate); `!isAuthorized(payload, readRequirements(...))` → 403 (decorators read the **verified payload**); `target.setUser(user)`; true.
  - `JwtAuthGuard` / `JwtClientAuthGuard`: inject their verifier token, their options token and `Reflector`; `canActivate` = `runAuthPipeline({ verifier, extractors: extractorSet(options.extractors), validateUser: options.validateUser, honorPublic: false, enabled: true }, …)`. These are the guards for per-route use and for socket.io gateways (`@UseGuards(JwtAuthGuard)`).
  - `export class GlobalAuthGuard` (internal, not exported from `index.ts`): same pipeline with `honorPublic: true`, `enabled: options.globalGuard !== false`; one instance per module, constructed in a factory (Task 5).

- [ ] **Step 1: Write the failing tests** in `guards.spec.ts` (keep the existing token cases passing against the new shapes):
  - per-route guard with `@Roles('admin')` route: token with `roles: ['admin']` → allowed; `roles: ['user']` → 403 `Forbidden`; no token → 401.
  - `@Public()` class + `@Roles()` method under `GlobalAuthGuard` → allowed without a token; the same route under the per-route guard → 401 (it ignores `@Public`).
  - `enabled: false` → allowed without a token, `request.user` unset.
  - cookie: verifier with `[fromCookie('at', { allowedOrigins: ['https://app.test'] })]`, POST without Origin → 403; with Origin → allowed; GET without Origin → allowed; the same token as Bearer on POST without Origin (verifier `[fromBearerHeader, fromCookie('at')]`) → allowed.
  - `validateUser`: returns `{ id: 1 }` → `request.user` is `{ id: 1 }` and `@Roles('admin')` still evaluated on the payload (`validateUser` returning `{ roles: ['admin'] }` for a payload without roles → 403); returns `true` → user is payload; returns `null` → 401; returns `42` → rejects with the exact Error message; throws `new ImATeapotException()` → same exception.
  - ws context stub with `client.handshake = { auth: { token }, headers: {} }` → allowed, `client.data.user` set; without token → throws `UnauthorizedException`, `client.data.user` undefined; cookie-borne handshake token with GET-less handshake and no Origin → 403.
  - unsupported (`'rpc'`) context → 401; with `@Public()` under `GlobalAuthGuard` → allowed.
- [ ] **Step 2: Run** `npx vitest run guards.spec` — Expected: FAIL.
- [ ] **Step 3: Implement**; update both modules' `new TokenVerifier(...)` calls (drop the extractor argument). Add a test: an HTTP request with an own `auth: { token }` property and no Authorization header → 401 under default extractors (the handshake extractor never runs for http).
- [ ] **Step 4: Run** `npx vitest run` — Expected: PASS (whole package).
- [ ] **Step 5: Commit** `feat(nestjs-auth): guard pipeline with CSRF, validateUser and authorization; verifier takes an extractor list`

### Task 5: Module wiring, options and boot checks

**Files:**
- Modify: `packages/nestjs-auth/src/authentication.module.ts`, `packages/nestjs-auth/src/authentication-client.module.ts`, `packages/nestjs-auth/src/options.validation.ts`, `packages/nestjs-auth/src/single-registration.ts`, `packages/nestjs-auth/src/jwks.controller.ts`, `packages/nestjs-auth/src/tokens.ts`
- Test: `packages/nestjs-auth/src/options.validation.spec.ts`, `packages/nestjs-auth/src/authentication.module.spec.ts`, `packages/nestjs-auth/src/authentication-client.module.spec.ts`

**Interfaces:**
- Consumes: Task 4 (`GlobalAuthGuard`, `runAuthPipeline`, option types), Task 2 (`isCookieExtractor`), Task 1 (`Public`).
- Produces:
  - Validation (both modules): `globalGuard` boolean if present else `Error('globalGuard must be a boolean')`; `extractors` non-empty array of functions else `Error('extractors must be a non-empty array of functions')`; `validateUser` function else `Error('validateUser must be a function')`.
  - Each module provides `{ provide: APP_GUARD, useFactory: (options, verifier, reflector) => new GlobalAuthGuard(...), inject: [<options token>, <verifier token>, Reflector] }` always (no-op when `globalGuard === false`, spec §4.1 "my call").
  - `export function assertSingleGlobalGuard(modules: ModulesContainer, metatype: Type, enabled: boolean): void` in `single-registration.ts`: per-`ModulesContainer` `WeakMap<ModulesContainer, Type>`; when `enabled` and another metatype is already recorded → throws `Error('AuthenticationModule and AuthenticationClientModule both install the global guard; set globalGuard: false on one of them')`. Called from each module class's `onModuleInit` (inject `ModulesContainer` and the module's options token).
  - Boot warning, once per module, when any configured extractor `isCookieExtractor` with `cookie.csrf` true and `cookie.allowedOrigins.length === 0`: logger warn `Cookie extractor without allowedOrigins: browsers that do not send Sec-Fetch-Site will be refused`.
  - `JwksController` gets `@Public()`.

- [ ] **Step 1: Write the failing tests:**
  - validation spec: each new option's wrong type throws the exact message; `extractors: []` throws.
  - module specs (real `Test.createTestingModule` / `NestFactory` with supertest where they already do): issuer registered alone → a plain controller route without token is 401, with `@Public()` 200, `GET /.well-known/jwks.json` without token 200; `globalGuard: false` → route without token 200; `registerAsync` factory returning `globalGuard: false` → 200; issuer + client both default → `app.init()` rejects with the exact message; issuer + client with client `globalGuard: false` → boots; cookie extractor without `allowedOrigins` → the warn is logged once (spy the Logger as existing specs do).
- [ ] **Step 2: Run** `npx vitest run options.validation.spec authentication.module.spec authentication-client.module.spec` — Expected: FAIL.
- [ ] **Step 3: Implement.** Existing specs that boot both modules or rely on open routes get `globalGuard: false` on one module or `@Public()` as needed; keep their assertions.
- [ ] **Step 4: Run** `npx vitest run` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(nestjs-auth)!: global AuthGuard on by default, globalGuard opt-out, boot checks`

### Task 6: Integration, compat apps and docs

**Files:**
- Modify: `packages/nestjs-auth/src/auth.integration.spec.ts`, `tests/fixtures/app.cjs`, `tests/fixtures/cases.cjs`, `packages/nestjs-auth/README.md`, `README.md` (if it lists the API), `CLAUDE.md`

**Interfaces:**
- Consumes: everything above via the public exports.

- [ ] **Step 1: Write the failing tests:**
  - `auth.integration.spec.ts`: the issuer + resource-server app sets the client's `globalGuard: false` and uses `@UseGuards(JwtClientAuthGuard)` on its routes; add a cookie flow (issuer-signed token in `Cookie: at=…`, POST with allowed `Origin` → 201/200, without → 403) and a `@RequireAmr('mfa')` route (token from `issueSession` with `amr: ['pwd']` → 403, `['pwd','mfa']` → 200).
  - `tests/fixtures/app.cjs`: client `globalGuard: false`; replace `GetUser` with `CurrentUser`; add `GET /health` with `Public()` and `GET /admin` with `Roles('admin')` on the issuer-guarded controller. `cases.cjs`: `/health` 200 without token; `/admin` 403 with a token issued without roles, 200 with `roles: ['admin']`; `/me` 401 without token.
- [ ] **Step 2: Run** `pnpm --filter @mik3dev/nestjs-auth test` and `pnpm build && pnpm test:compat` — Expected: FAIL on the new cases before the fixture/app changes are complete, PASS after.
- [ ] **Step 3: Docs.** README: a "Protecting routes" section (global guard default, `@Public`, `globalGuard: false`, the both-modules rule, per-route guards for the other module and for socket.io gateways), authorization decorators (any/all/any, override not merge, 403), **bold note that decorators do nothing on a route no guard runs on**, cookie + CSRF (allowedOrigins, `Sec-Fetch-Site`, `csrf: false`, Bearer never checked, socket.io handshake always checked), `validateUser` contract, contexts (HTTP, GraphQL `context: ({ req }) => ({ req })`, socket.io; RPC/raw ws not supported), explicit `extractors` replace the defaults (add `fromSocketIoHandshake` yourself), breaking changes (`@GetUser` removed, routes closed by default). CLAUDE.md: update the phase list and add a "Guards" bullet summarising the pipeline order and the boot rules.
- [ ] **Step 4: Run the full pipeline** `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm --filter @mik3dev/auth-crypto check:package && pnpm --filter @mik3dev/nestjs-auth check:package && pnpm test:compat && pnpm audit --prod --audit-level high` — Expected: all green, compat nest11 and nest12 pass.
- [ ] **Step 5: Commit** `test(compat): global guard, @Public, @Roles; docs: phase 4 Nest DX`
