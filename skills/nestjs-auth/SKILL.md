---
name: nestjs-auth
description: "Use when adding or changing authentication in a NestJS app with @mik3dev/nestjs-auth, @mik3dev/auth-crypto, @mik3dev/auth-password or @mik3dev/auth-envelope: issuing or verifying JWT access tokens, login, refresh tokens and sessions, logout and revocation, protecting routes with guards, roles or scopes, JWKS and signing-key rotation, password hashing, or sealing (encrypting) secrets. Also use when migrating from Passport, passport-jwt, @nestjs/jwt or nestjs-authentication-module to these packages."
---

# nestjs-auth

Security-first JWT auth for NestJS 11 and 12. No Passport, no `@nestjs/jwt`. This file holds the rules;
the references hold the API, step by step. Read the reference for the task before writing code.

## 1. Pick the package

| Need | Install | Import from |
|---|---|---|
| App that logs users in and issues tokens (issuer) | `@mik3dev/nestjs-auth` | `AuthenticationModule`, `AuthenticationService` |
| API that only validates tokens (resource server) | `@mik3dev/nestjs-auth` | `AuthenticationClientModule` |
| Password hashing (argon2id) as a Nest module | `+ @mik3dev/auth-password` | `@mik3dev/nestjs-auth/password` |
| Sealing secrets / keys at rest as a Nest module | `+ @mik3dev/auth-envelope` | `@mik3dev/nestjs-auth/envelope` |
| Keys, JWT or JWKS without Nest | `@mik3dev/auth-crypto` | `@mik3dev/auth-crypto` |

- `@mik3dev/auth-crypto` comes with `@mik3dev/nestjs-auth`; its key types, `importKey` and `signJwt` are
  re-exported from the root.
- `@mik3dev/auth-password` and `@mik3dev/auth-envelope` are optional peers: install them only when you
  import the `/password` or `/envelope` subpath. The root entry never loads them.
- Node floors: `>= 22.12.0` for `@mik3dev/nestjs-auth` and `@mik3dev/auth-crypto`; `>= 24.7.0` for
  `@mik3dev/auth-password`; `>= 24.7.0` with OpenSSL >= 3.5 for `@mik3dev/auth-envelope` and for
  ML-DSA-65 signing or verifying.
- Peers: `@nestjs/common` and `@nestjs/core` 11 or 12; `@nestjs/websockets` only for socket.io gateways.
- Full apps: https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples
  (`auth-server` issuer, `resource-api` resource server).

## 2. Non-negotiable rules

Breaking any of these is a security bug or a boot failure. Follow them even if the user's code does otherwise.

1. Register each module once per application (`AuthenticationModule`, `AuthenticationClientModule`,
   `PasswordModule`, `EnvelopeModule`), in the root module. They are global: feature modules need no import.
   A second registration fails boot.
2. The global guard is on by default: every route needs a valid access token unless it is `@Public()`.
   Mark login, refresh, health and other open routes `@Public()`; never set `globalGuard: false` to
   "fix" a 401.
3. Never combine `@Public()` with `@Roles`, `@Scopes`, `@RequireAmr`, `@UseClientAuth()` or
   `@UseIssuerAuth()` (method, class or base class). It throws at class load.
4. An app with both modules sets `globalGuard: false` on one of them (else `app.init()` fails) and marks
   the routes of that one with `@UseClientAuth()` / `@UseIssuerAuth()`.
5. Per-route guards: `JwtAuthGuard` in an issuer app, `JwtClientAuthGuard` in a resource server
   (`JwtAuthGuard` there fails DI). Never add one to a route the same module's global guard already
   covers: the pipeline runs twice. Per-route guards ignore `@Public()`.
6. NestJS 11 runs no global guard on WebSocket gateways: add `@UseGuards(JwtAuthGuard)` (issuer) or
   `@UseGuards(JwtClientAuthGuard)` (resource server) to every Nest 11 gateway, unless the gateway class
   or every one of its message handlers is `@Public()`. Nest 12 covers message handlers, not
   `handleConnection`.
7. Session data (roles, scope, claims) is frozen at login and copied into every refreshed token. After a
   role, permission or password change, call `revokeAllSessions(subject)`. Access tokens already issued
   stay valid until `exp` unless `revokeAccessToken(payload)` is called, which needs the same
   `revocationStore` set on the issuer and on every resource server.
8. The in-memory refresh and revocation stores are single-process and lost on restart. More than one
   issuer instance needs one shared `RefreshTokenStore` whose `consume` is atomic per token hash. More
   than one verifier (issuer instances, resource servers or their replicas) needs one shared
   `TokenRevocationStore` that every verifier reads and the issuer writes.
9. A `fromCookie` extractor has CSRF on: an unsafe request (POST, PUT, ...) carrying the cookie passes
   only with `Sec-Fetch-Site: same-origin` or an `Origin` exactly equal to an `allowedOrigins` entry.
   List the front-end origins there (boot warns when it is empty). Never set `csrf: false` for a browser app
   unless every auth cookie is `SameSite=Strict` or another CSRF defence is in place.
10. Rotate signing keys at least 15 minutes apart: clients cache the JWKS for up to 10 min, the endpoint
    for 5 more. Publish the new key as `next` before it becomes `active`.
11. Signing algorithms are `Ed25519` (default), `ES256`, `ES384`, `PS256`, `RS256` and `ML-DSA-65`.
    There is no `HS*`, `none` or `EdDSA`: never add a shared-secret or unsigned path.
12. At login, when the user does not exist, call `verifyDummy(password)` before returning 401, so timing
    does not reveal which accounts exist.
13. Never log, print, commit or hard-code keys, KEKs, peppers, tokens, refresh tokens or passwords.
    Generate keys at runtime or read them from env / a secret manager; seal stored keys with the envelope.
14. Keep errors generic: guards answer `Unauthorized` (401) or `Forbidden` (403) and never say which check
    failed. Do not add messages that do. `Service Unavailable` (503) means the keys or the denylist could
    not be read: clients retry and keep the token, they do not log the user out.

## 3. References

Read only the file for the task at hand. Migrating from Passport, `@nestjs/jwt` or
`nestjs-authentication-module`: start with issuer.md or resource-server.md, then routes-and-guards.md; see also
https://github.com/mik3dev/nestjs-authentication-module#migrating-from-nestjs-authentication-module

- [references/issuer.md](references/issuer.md): setting up the issuer, login / refresh / logout endpoints,
  `issueSession` and the other session methods, refresh and revocation stores, the JWKS endpoint.
- [references/resource-server.md](references/resource-server.md): an API that validates tokens from an
  issuer, local `keys` vs `jwksUrl`, `audience`, tokens from another issuer (`allowGenericTyp`).
- [references/routes-and-guards.md](references/routes-and-guards.md): protecting routes, roles, scopes,
  `@CurrentUser`, `validateUser`, cookies and CSRF, GraphQL and socket.io, Nest 11 vs 12.
- [references/keys-and-rotation.md](references/keys-and-rotation.md): choosing an algorithm, providing
  keys, key stores, `kid`, rotating keys, ML-DSA-65.
- [references/passwords.md](references/passwords.md): hashing and verifying passwords, rehash on login,
  peppers, password policy, breach check (HIBP), generators.
- [references/envelope.md](references/envelope.md): encrypting secrets or signing keys at rest, KEKs,
  context strings, rewrap after a KEK rotation.
- [references/troubleshooting.md](references/troubleshooting.md): a boot error, a warning in the logs or an
  unexpected 401 / 403 / 503; look up the exact message.
