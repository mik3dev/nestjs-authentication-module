# Phase 4 design — Nest DX

- **Date:** 2026-12-13
- **Status:** Draft, pending approval (builder check done; answers folded in as "my call")
- **Parent spec:** `docs/specs/2026-12-13-revamp-design.md` §6.4, §9 item 4
- **Branch:** `feat/phase4-nest-dx` (from `main` e3b6bb1)

## 1. Intent

Today a route is protected by putting `@UseGuards(JwtAuthGuard)` (issuer) or `@UseGuards(JwtClientAuthGuard)` (resource server) on it, the token comes only from `Authorization: Bearer`, and `@GetUser()` works only over HTTP. Authorization (roles, scopes, step-up) is left to the app.

Phase 4 makes the secure path the default path in a Nest app:

- one global `AuthGuard`, **on by default**: every route needs a valid access token unless marked `@Public()`;
- declarative authorization: `@Roles()`, `@Scopes()`, `@RequireAmr()`;
- the token can come from an `httpOnly` cookie, with built-in CSRF protection;
- `@CurrentUser()` in HTTP, GraphQL and socket.io;
- an app hook `validateUser(payload)` for checks the token cannot carry (banned user, token version).

Why: security-first open-source library. A forgotten guard must fail closed (401), not leave a route open; cookie transport must not open a CSRF hole by default.

## 2. Goals, non-goals, anti-goals

**Goals**
- Global `AuthGuard` installed by the module, default on, `globalGuard: false` opt-out.
- `@Public()`, `@Roles()`, `@Scopes()`, `@RequireAmr()`, evaluated by the same guard after authentication.
- Cookie extractor `fromCookie(name, …)` with an Origin / `Sec-Fetch-Site` check (C1), default on for cookie-borne tokens.
- Contexts: HTTP (Express and Fastify), GraphQL (via the HTTP request in the GraphQL context), socket.io (handshake).
- `@CurrentUser()` replaces `@GetUser()`.
- `validateUser` hook on both modules.

**Non-goals (this phase)**
- RPC / microservice token extraction (follow-up). Corrected during implementation: `@CurrentUser()` is `undefined` in RPC (the guards never store a user there).
- The raw `ws` adapter (follow-up).
- Setting cookies: the library reads the access token from a cookie; the app sets it at login (parent spec: no session-cookie framework).
- Policy engines, ABAC, resource ownership (parent spec non-goal).
- Double-submit CSRF tokens (C3), a refresh-token cookie flow.

**Anti-goals** (failure even if it "works")
- Any route reachable without a token because a decorator or a guard was forgotten.
- Two trust sources mixed: a token valid for the issuer accepted on a route meant for the remote JWKS, or the reverse.
- A cookie-borne token accepted on a state-changing request from another origin.
- Authorization errors that reveal which role, scope or `amr` was missing.
- A guard that silently allows in a context it does not understand.
- A runtime dependency on `@nestjs/graphql`, `@nestjs/websockets`, `socket.io` or `cookie-parser`. Corrected during implementation: `@nestjs/websockets` is an optional peer (`peerDependenciesMeta.optional`), loaded with a dynamic `import()` only to throw `WsException`; the workspace sets `autoInstallPeers: false`.

## 3. Approaches

### 3.1 Global guard default (chosen: A)
- **A. On by default**, `globalGuard: false` to opt out. Secure default; breaks apps that relied on open routes (acceptable: alpha).
- B. Opt-in `globalGuard: true`. Explicit, but the insecure state is the unconfigured one.

### 3.2 Both modules in one app (chosen: A1)
- **A1. Boot fails** when the issuer and the client module both have the global guard on; the message asks for `globalGuard: false` on one.
- A2. Issuer silently wins. Confusing: routes meant for remote tokens validate against local keys.
- A3. One guard accepting either verifier. Rejected: widens trust to the union of both sources.

### 3.3 Cookie CSRF (chosen: C1)
- **C1. Built-in Origin / `Sec-Fetch-Site` check** for cookie-borne tokens, on by default, `csrf: false` to opt out.
- C2. Extractor only plus a warning. Insecure default.
- C3. Double-submit token. Needs frontend coordination and a second cookie the library does not set.

### 3.4 Contexts (chosen)
HTTP, GraphQL and socket.io complete; RPC and raw `ws` are follow-ups.

### 3.5 Implementation shape (my call, not discussed)
One `AuthGuard` class bound per module to that module's verifier and options (registered as `APP_GUARD` by the module when `globalGuard` is on), with metadata via `Reflector`. The alternative, separate global guard classes per module, duplicates the authorization logic for no gain.

## 4. Decided behaviour

### 4.1 `AuthGuard` (global)
- Each module (`AuthenticationModule`, `AuthenticationClientModule`) takes `globalGuard?: boolean` (default `true`) in its normal options (so `registerAsync` factories can set it). *My call:* the module **always** provides `APP_GUARD` with an `AuthGuard` bound to its verifier and its resolved options; when the resolved `globalGuard` is `false` that guard allows everything (no-op), because a `DynamicModule`'s providers cannot depend on a factory-resolved value.
- If both modules are registered in one app and both resolve `globalGuard !== false`, the app fails at boot (`onModuleInit` or equivalent, once options are resolved) with a fixed message naming `globalGuard: false`. The check reuses the per-app `ModulesContainer` approach of `single-registration.ts`.
- *My call:* the issuer's `JwksController` is `@Public()`; a test boots the issuer with the guard on and fetches the JWKS without a token.
- *My call:* when both modules are registered, the other module's routes use its per-route guard (`@UseGuards(JwtClientAuthGuard)` or `JwtAuthGuard`). The compat fixtures keep the issuer's guard global and set the client to `globalGuard: false`. Corrected during implementation: such routes use the markers `@UseClientAuth()` / `@UseIssuerAuth()` (each = metadata naming the module + `@UseGuards(JwtClientAuthGuard | JwtAuthGuard)`). A global guard skips a route only when the marker names the other module; its own-module marker is ignored (the pipeline runs). Markers combine with `@Roles` / `@Scopes` / `@RequireAmr`, throw with `@Public()` (the combination error, which names the markers since round 4) and with a different marker on the method or its class (round 4). This replaces the earlier `@Public()` + `@UseGuards(JwtClientAuthGuard)` pattern.
- Order inside `canActivate`:
  1. `@Public()` on the handler or class: allow, do not read a token. `request.user` stays unset.
  2. Resolve the context (§4.5). Unsupported context type: deny (401). `@Public()` still wins (checked first).
  3. Extract and verify the token (existing `TokenVerifier`: 401 on any token failure).
  4. CSRF check for a cookie-borne token (§4.4): 403.
  5. `validateUser` hook (§4.3).
  6. Authorization decorators (§4.2): 403.
  7. Store the user (§4.5) and allow.
- *My call:* `TokenVerifier` may change shape (constructor takes the extractor list; `verify` reports which extractor matched, e.g. `{ payload, fromCookie }`) so the guard can run the CSRF check; internal API, existing guard specs are updated.
- `JwtAuthGuard` and `JwtClientAuthGuard` stay exported for per-route use when the global guard is off. They gain the same pipeline (extractors, CSRF, `validateUser`, authorization decorators) but do not read `@Public()`.
- Corrected during implementation: the global guard (`APP_GUARD`) does run on socket.io message handlers (`@nestjs/websockets` builds its guards context from the application's global guards), so no `@UseGuards` is needed on a gateway while it is on; each message is verified from the handshake. With `globalGuard: false`, the app puts `@UseGuards(JwtAuthGuard)` / `@UseGuards(JwtClientAuthGuard)` on the gateway. Nest guards do not run on `handleConnection`: a client can connect unauthenticated, and apps that must refuse that do it themselves (for example disconnect in `handleConnection`). The same pipeline applies.

### 4.2 Authorization decorators
- `@Roles(...roles)`: the token's `roles` claim (array of strings) must contain **at least one** of them.
- `@Scopes(...scopes)`: the token's `scope` claim (space-delimited string) must contain **all** of them.
- `@RequireAmr(...methods)`: the token's `amr` claim must contain **at least one** of them.
- On a handler and its class, the handler's value **replaces** the class's (Reflector `getAllAndOverride`); no merging.
- Different decorators combine with AND (e.g. `@Roles('admin') @RequireAmr('mfa')` needs both).
- Called with no arguments, an empty string, or a non-string: throws at decoration time (class load = boot).
- A claim of the wrong type (e.g. `roles` not an array of strings) counts as not satisfied: 403.
- Failure is `ForbiddenException('Forbidden')`, fixed message, nothing about what was missing. Not logged per request.
- Corrected during implementation: `@Public()` combined with `@Roles` / `@Scopes` / `@RequireAmr` throws at class load (`@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth`): on one method, on a class and any of its methods, or on one class, in either decorator order. The check also covers inheritance: a method-level authorization decorator or marker throws when the class (through its base classes) is `@Public()`, and a method-level `@Public()` throws when the class carries authorization metadata. At runtime the pipeline ignores `@Public()` (even inherited) whenever the route has authorization requirements or a marker (fail closed). In a two-module app use `@UseClientAuth()` (§4.1), which combines with authorization decorators. A route cannot be both public and role-gated, so an ambiguous setup fails at boot instead of silently ignoring the requirement.

### 4.3 `validateUser`
- Option on both modules: `validateUser?: (payload: JwtPayload, context: ExecutionContext) => unknown | Promise<unknown>`. Corrected during implementation: typed as returning `object | boolean | null | undefined` (or a Promise of it), and it receives a frozen deep copy of the payload (`structuredClone` + deep freeze); authorization reads the original. Authorization reads `roles` / `scope` / `amr` as own properties only.
- Runs after verification and CSRF, before authorization decorators.
- Returns an object: that object becomes the user (§4.5), and authorization decorators read `roles` / `scope` / `amr` **from the verified payload**, not from the returned object (so the hook cannot accidentally grant a role).
- Returns `true`: the verified payload is the user (*my call*).
- Returns `null`, `undefined` or `false`: 401.
- Returns any other non-object (number, string, …): programmer error, `Error('validateUser must return an object, true, or a falsy value')`, i.e. Nest's 500 (*my call*).
- Throws: the error propagates unchanged (an `HttpException` keeps its status; anything else becomes Nest's 500). Same rule as store errors in phase 3.
- Not set: the user is the verified payload.

### 4.4 Extractors and the cookie
- Options gain `extractors?: TokenExtractor[]` (default `[fromBearerHeader]`), tried in order; the first that returns a token wins. An empty array fails boot.
- `fromCookie(name, options?)` is exported. It parses the request's `Cookie` header itself (own properties only, like `fromBearerHeader`; no `cookie-parser`); if `request.cookies` exists it is ignored, so behaviour does not depend on middleware. Cookie name: RFC 6265 token characters; invalid name throws at creation. Value: the same b64token charset as `fromBearerHeader`; anything else is no token. Duplicate cookies with that name: no token (ambiguous, fail closed).
- `fromCookie` options: `allowedOrigins?: string[]` (exact origins, `scheme://host[:port]`, validated at creation), `csrf?: boolean` (default `true`).
- The guard knows a token came from a cookie extractor (builder decides the mechanism, e.g. a marker on the extractor; custom extractors are treated as non-cookie).
- CSRF check (C1), only for a cookie-borne token with `csrf !== false`:
  - HTTP and GraphQL: applies to methods other than `GET`, `HEAD`, `OPTIONS`. GraphQL queries over `GET` are exempt like any GET; servers refuse mutations over GET (*my call*).
  - socket.io: applies to the handshake always (cross-site WebSocket hijacking).
  - Passes if `Sec-Fetch-Site` is `same-origin`, or `Origin` is exactly one of `allowedOrigins`.
  - Anything else fails: `Origin: null`, `Sec-Fetch-Site: same-site` / `cross-site` without an allowed `Origin`, and both headers missing (fail closed; non-browser clients use Bearer).
  - Failure: `ForbiddenException('Forbidden')`.
- Boot rule: a cookie extractor with `csrf !== false` and no `allowedOrigins` is allowed (same-origin apps rely on `Sec-Fetch-Site`), but the module logs one boot warning that browsers without `Sec-Fetch-Site` will be refused.
- Bearer tokens are never CSRF-checked.

### 4.5 Contexts
- `context.getType()`:
  - `'http'`: request from `switchToHttp().getRequest()`. Express and Fastify (both expose `headers`; Fastify's `request.raw` is not needed for headers).
  - `'graphql'`: request is `context.getArgByIndex(2)?.req` (the conventional GraphQL context shape), read without importing `@nestjs/graphql`. Missing `req`: deny (401). Subscriptions over websockets are out of scope (deny unless `@Public()`). Corrected during implementation: the guard detects them (`getArgByIndex(3)` resolver info with own `operation.operation === 'subscription'`) and denies with 401, since a `req` in the connection context would otherwise let a long-lived subscription skip per-request auth.
  - `'ws'`: client is `switchToWs().getClient()`; the "request" given to extractors is `client.handshake` (socket.io: has `headers` and `auth`). A built-in socket.io extractor `fromSocketIoHandshake` reads `handshake.auth.token` (string, b64token charset) and falls back to the handshake's `Authorization: Bearer`; it is exported, and added to the **default** extractor list for the `ws` context only. Explicit `extractors` replace the defaults in every context, so an app that sets `extractors` and uses socket.io adds `fromSocketIoHandshake` itself (*my call*; documented). Builder decides whether to verify once per connection (cache on `client.data`) or per message; per message is acceptable for v1. Corrected during implementation: verification is per message. The socket user is never deleted before verifying (a concurrent message keeps it): a success stores the user and marks it as ours; a failure deletes `client.data.user` only if it is a user this library stored; a `@Public()` message and a disabled guard leave it as is. (Superseded in round 4: `@CurrentUser()` on ws reads only the user verified for that message's payload, so a `@Public()` handler gets `undefined`.) Denials on ws are `WsException('Unauthorized' | 'Forbidden')` (Nest's `BaseWsExceptionFilter` reports only `instanceof WsException`, else "Internal server error"); `@nestjs/websockets` is not a dependency, so it is loaded lazily with `import()` from the app at the first denial, falling back to the HTTP exceptions when absent.
  - Anything else (`'rpc'`, unknown): deny (401) unless `@Public()`.
- Where the user is stored: HTTP and GraphQL: `request.user`; socket.io: `client.data.user`. Corrected during implementation: on socket.io `@CurrentUser()` is per message (a WeakMap keyed by the message payload, `args[1]`, which is the same object for guards and param decorators in @nestjs/core 11 and 12; pinned on both majors by `tests/fixtures/ws.cjs` in the compat apps). Corrected after phase 4: Nest 11 never runs global guards (`APP_GUARD`) on gateways, so there a gateway needs `@UseGuards(JwtAuthGuard)`; only Nest 12 gives gateway coverage from the global guard. `client.data.user` is the connection's last verified user, not proof for the current message.
- `@CurrentUser(property?)`: reads the stored user for the current context (HTTP / GraphQL: `request.user`; ws: `client.data.user`; rpc: `context.switchToRpc().getContext()?.user`, whatever an app guard put there). Corrected during implementation: rpc returns `undefined`; ws returns the user verified for this message's payload (round 4), not `client.data.user`. Returns `undefined` when absent. With a property, returns `user?.[property]` using own properties only.
- `@GetUser()` is removed (breaking, alpha); the README and CHANGELOG note it.

### 4.6 Options validation
Every new option is validated at boot by `options.validation.ts`, fail closed, same style as today: `globalGuard` boolean, `extractors` non-empty array of functions, `validateUser` function. Unknown keys behave as today.

## 5. Constraints
- Peer ranges stay `^11.0.0 || ^12.0.0`; everything works on both (compat apps cover it).
- No new runtime dependencies. GraphQL and socket.io tests may add dev dependencies to the package's tests only if they resolve under the workspace's `minimumReleaseAge` policy; otherwise test those paths with hand-built `ExecutionContext` stubs.
- TS 6 `isolatedModules`: decorated signatures use `import type` (TS1272).
- Error responses stay generic: 401 `Unauthorized`, 403 `Forbidden`.
- Coverage thresholds stay 80% per metric; `check:package` and `test:compat` stay green.

## 6. Testing
- Unit: decorators (argument validation, override vs merge), authorization checks (any vs all, wrong-typed claims), `fromCookie` (parsing, duplicates, charset, prototype pollution), CSRF matrix (method x `Sec-Fetch-Site` x `Origin` x allowed list), context resolution per type.
- Integration (supertest, real Nest apps): global guard on by default (401 without token, `@Public()` 200), `globalGuard: false`, both modules on fails boot, issuer + client in one app with one guard off, cookie flow with and without an allowed Origin, `validateUser` (replace user, null = 401, throw propagates).
- GraphQL and socket.io: context stubs at minimum; a real app only if the dev dependencies resolve (§5).
- Compat apps (`tests/fixtures`): update to the new defaults (they register both modules, so one sets `globalGuard: false`) and add a `@Public()` and a `@Roles()` case.

## 7. Left to the builder
- Exact export shape for the per-module bound guard (§4.1) and the cookie-extractor marker (§4.4).
- Per-connection vs per-message verification on socket.io.
- File layout under `src/guards`, `src/decorators`, `src/verification`.
- Whether to warn at boot for `@Public()` combined with authorization decorators.

## 8. Follow-ups (not this phase)
- RPC token extraction (per transport), raw `ws` adapter.
- GraphQL subscriptions over websockets.

Corrected during implementation (round 3): every internal DI token in `tokens.ts` is a Symbol; none is exported from the package, so this is not a public API change.

Corrected during implementation (round 4): a method marker that differs from its (inherited) class marker, or two different markers on one method, throws `@UseClientAuth() and @UseIssuerAuth() cannot be combined` (replacing "method marker overrides class marker"). Auth decorators on a getter / setter (and, after phase 4, a property) throw `<decorator> can only decorate methods or classes`.
