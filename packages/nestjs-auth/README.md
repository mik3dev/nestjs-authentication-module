# @mik3dev/nestjs-auth

> **Status: alpha.** The API will change before 1.0. See the [revamp design](../../docs/specs/2026-12-13-revamp-design.md).

JWT authentication for NestJS services: an **issuer** module that signs and validates tokens and publishes a JWKS, and a **resource-server** module that only validates them.

- Ed25519 by default (also ES256, ES384, PS256, RS256, and opt-in ML-DSA-65), built on [jose](https://github.com/panva/jose) through [`@mik3dev/auth-crypto`](../auth-crypto)
- Sessions: short-lived `at+jwt` access tokens plus opaque, single-use refresh tokens with rotation and reuse detection
- Logout, `revokeAllSessions` and optional access-token revocation by `jti`
- Key rotation without downtime: a `next` key is published before it signs
- `/.well-known/jwks.json` endpoint (cacheable)
- Remote JWKS validation with a flood-resistant key cache, timeouts and a size cap
- Options validated at boot: misconfiguration fails fast instead of silently weakening checks
- Native guards (no Passport), a default-on global guard, `@Public()`, `@Roles()` / `@Scopes()` / `@RequireAmr()` and a `@CurrentUser()` decorator for HTTP, GraphQL and socket.io
- Bearer, cookie (with a CSRF origin check) and socket.io handshake token sources
- Optional `EnvelopeModule` (sealed signing keys and peppers) and `PasswordModule` (argon2id, policy, HIBP) on the `/envelope` and `/password` subpaths

## Installation

```bash
pnpm add @mik3dev/nestjs-auth
# or
npm install @mik3dev/nestjs-auth
```

Requires Node.js >= 22.12 and NestJS 11 or 12 (the optional `/envelope` and `/password` subpaths need Node >= 24.7.0 and their peer; see [Sealed secrets and passwords](#sealed-secrets-and-passwords-envelope-password)). Passport, `@nestjs/jwt` and `jwks-rsa` are not needed. `@nestjs/websockets` is an **optional peer**: apps with socket.io gateways already have it, and the guards use it to report denials as `WsException`; without it nothing changes for HTTP and GraphQL.

### Migrating from `nestjs-authentication-module`

Change the import path, then check the breaking changes:

```diff
- import { AuthenticationModule } from 'nestjs-authentication-module';
+ import { AuthenticationModule } from '@mik3dev/nestjs-auth';
```

Breaking changes since `1.0.0-alpha.7`:

- **`verifyJwt` of `@mik3dev/auth-crypto` needs `typ`**: `{ values: ['at+jwt'] }` for access tokens, `{ values: ['JWT'] }` for ID tokens, `'any'` for no check, which is what leaving it out did. Without it, an ID token passed for an access token when both had the same issuer and audience. TypeScript points at each call. The guards always checked it.
- `KeyStore` has no `rotate` any more: the library never called it. `MemoryKeyStore.rotate()` stays, and so can the one of a store of your own; type the variable as your class, not as `KeyStore`.
- The type `CookieExtractor` is not exported: `fromCookie` returns a `TokenExtractor`.

Breaking changes since `1.0.0-alpha.5`:

- **A `RefreshTokenStore` of your own has to change, and TypeScript does not point at it.** A used token must stay `reused` while any token of its family is alive, also after its own expiry. Before, it became `invalid`, so a stolen session went unnoticed when the real app came back late. Drop the expiry check for used tokens in `find` and `consume`, and prune a family only as a whole (see [Stores](#stores)). Run the updated contract tests against your store. They cannot see a TTL or a pruning job (a Redis key that expires with its token, a cron `DELETE`), so check those by hand.
- `revokeSession` with a used token that has expired ends the session, instead of doing nothing.

Breaking changes since `1.0.0-alpha.4`:

- **An outage is a 503, not a 401.** When a guard cannot read the keys (the key store throws, the JWKS was never fetched) or the `revocationStore`, it cannot tell whether the token is good. It still refuses the request, now with `503 Service Unavailable` and no `WWW-Authenticate`, so that clients keep the token and retry instead of sending the user to log in. A client or proxy that expected 401 there should treat 503 as temporary.
- **A `RefreshTokenStore` of your own has to change** (see [Stores](#stores)): add `find`, return `clientId` with `status: 'reused'`, and keep the whole `session`, which has three new fields. TypeScript points at each place; a store without `find` fails boot. Sessions already stored keep working, as long as the app does not start to pass `clientId` for them. With several instances, upgrade all of them before you use `clientId`, `audience` or `loginId`: an older one that refreshes such a session ignores all three.
- **A reserved name in `claims` throws** (`claim "sid" is reserved: use the loginId option`) instead of being dropped. An app that spreads a whole user object there (`claims: { ...user }`) has to pick the fields it wants.
- `client_id` and `sid`, reserved without a way to set them since `1.0.0-alpha.4`, now have one: the `clientId` and `loginId` options. Sessions that still carry them inside `claims` are not migrated: once you pass `clientId`, those users log in again.

Breaking changes since `1.0.0-alpha.3`:

- **Unknown options fail boot.** A mistyped option used to be ignored: `sessionMaxAgee: '30d'` left sessions without a cap. Now both modules, their `registerAsync` wrappers, `fromCookie`, the entries of `keys` and `MemoryKeyStore.generate` reject it by name (see [Validation](#validation)). `issueSession` does the same when it is called.
- **The password policy asks for 15 characters by default**, not 8 (`PasswordModule`, `checkPassword`). NIST SP 800-63B-4 requires 15 when the password is the only factor. With a second factor, set `minLength: 8`. Existing hashes keep verifying.
- `sid`, `client_id` and `cnf` are now reserved claims: `issueSession` drops them from `claims`, and a session that already carries them loses them at its next refresh. Rename yours.
- `JwtPayload.sub` and `JwtPayload.exp` are no longer optional in the types: every accepted token has them. Checks such as `if (!user.sub)` can go; code that builds a `JwtPayload` by hand must set both.
- `IS_PUBLIC_KEY`, `ROLES_KEY`, `SCOPES_KEY`, `AMR_KEY` and the type `AuthModuleKind` are no longer exported. They were internal and undocumented. A guard of your own can ask [`isPublic`](#a-global-guard-of-your-own) instead of reading `IS_PUBLIC_KEY`.

Breaking changes since phase 3 (phase 4, Nest DX):

- **Routes are closed by default.** Each module installs a global guard, so every route needs a valid token unless it carries `@Public()`. Add `@Public()` to login, refresh, health and any other open route, or set `globalGuard: false` to keep the old per-route behaviour (see [Protecting routes](#protecting-routes)).
- `Public()`, `Roles()`, `Scopes()` and `RequireAmr()` now return `ClassDecorator & MethodDecorator` (no `.KEY` property on the result).
- `@GetUser()` is removed. Use `@CurrentUser()` (same arguments; it also works in GraphQL and socket.io).
- With the global guard on, drop `@UseGuards(JwtAuthGuard)` from the same module's HTTP and GraphQL routes (and gateways on NestJS 12): the pipeline would run twice. **On NestJS 11 keep it on every gateway**: global guards never run on gateways there (see [Contexts](#contexts)).
- Registering both modules with the global guard on in one app fails at init; set `globalGuard: false` on one (see [Protecting routes](#protecting-routes)).

Breaking changes since `1.0.0-alpha.0`:

- `privateKey` / `publicKey` options are gone. Use `keys: [{ privateKey }]` (issuer) or `keys: [{ publicKey }]` (client), or `keyStore` on the issuer.
- The default algorithm is `Ed25519`, not RS256. RS256 keys keep working; pass them in `keys` (the algorithm is inferred).
- The `kid` is now the RFC 7638 thumbprint of the public key, not `auth-key-1`. Keys are matched by `kid`, so a resource server still on the old release cannot validate tokens from the new issuer. Upgrade resource servers first.
- Passport strategies are removed (`JwtStrategy`, `RefreshStrategy`, `JwtClientStrategy`). Use the guards (`JwtAuthGuard`, `JwtClientAuthGuard`). `@nestjs/jwt`, `@nestjs/passport`, `passport`, `passport-jwt` and `jwks-rsa` are no longer dependencies. Remove them unless your app uses them.
- A remote JWKS requires a `kid` in the token header.
- The issuer and client modules can now be imported in the same app.
- An issuer key passed as a JWK that already carries a `kid` now uses that `kid`, not the thumbprint. Remove the `kid` member (or set `kid` explicitly) to keep thumbprint kids.
- Both modules are global, and each can be registered only once per application: a second registration fails boot.

Breaking changes since `0.x`:

- `accessTokenExpiresIn` and `refreshTokenExpiresIn` are required.
- Options are validated at boot (see [Validation](#validation)).
- Tokens must carry `sub` and `exp`. Tokens issued by 0.x (no `typ`, no `jti`) are rejected by default (re-login needed); see the phase 2 notes below for `allowGenericTyp`.
- `jwksUrl` must be `https` (or set `allowInsecureJwksUrl` for local development).

Breaking changes since phase 2 (sessions and tokens):

- `token_use` is removed. Access tokens are told apart by the JOSE header `typ: at+jwt`, and `token_use` is a reserved claim callers cannot set.
- `signAccessToken` and `signRefreshToken` are removed. Use `issueSession` / `refreshSession` (see [Sessions](#sessions)).
- `JwtRefreshGuard` is removed. Refresh tokens are opaque strings handled by `refreshSession`, not JWTs.
- `allowMissingTokenUse` is replaced by `allowGenericTyp` (see [Resource server](#resource-server)). The removed option now fails boot with `allowMissingTokenUse was removed; use allowGenericTyp`, and `allowGenericTyp` on the issuer fails boot with `allowGenericTyp is an AuthenticationClientModule option`. Both fail even when the key is present with value `undefined`.
- Refresh tokens are stored (as SHA-256 hashes): the issuer now needs a `refreshTokenStore` outside single-process setups.
- Tokens issued by earlier alphas (no `typ`, no `jti`) are rejected by default: re-login needed. A client with `allowGenericTyp: true` still accepts typ-less tokens (`typ` `JWT` or missing), unless they carry a `token_use` other than `access`.

## Issuer (auth service)

```typescript
import { Module } from '@nestjs/common';
import { AuthenticationModule } from '@mik3dev/nestjs-auth';

@Module({
  imports: [
    AuthenticationModule.register({
      // Ed25519 PKCS#8 PEM (or an EC / RSA key, or a JWK JSON string)
      keys: [{ privateKey: process.env.JWT_PRIVATE_KEY! }],
      issuer: 'https://auth.example.com',
      audience: 'orders-api',                  // every resource server must expect this same value
      accessTokenExpiresIn: '15m',
      refreshTokenExpiresIn: '7d',
    }),
  ],
})
export class AppModule {}
```

Both modules are **global**: register each once per application (a second registration of the same module fails boot), normally in the root module, and the guards and `AuthenticationService` work in every feature module without importing the auth module again (as the Passport strategies of the old release did).

With configuration from DI (the factory runs once):

```typescript
import { ConfigModule, ConfigService } from '@nestjs/config';

AuthenticationModule.registerAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    keys: [{ privateKey: config.getOrThrow('JWT_PRIVATE_KEY') }],
    issuer: config.getOrThrow('JWT_ISSUER'),
    audience: config.getOrThrow('JWT_AUDIENCE'),
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
  }),
});
```

### Sessions

After your app authenticates a user, `issueSession` returns an access token (`typ: at+jwt`, fresh `jti`) and an opaque refresh token. `refreshSession` consumes a refresh token and returns a new pair; `revokeSession` is logout.

```typescript
import { Body, Controller, Get, HttpCode, Post } from '@nestjs/common';
import { AuthenticationService, CurrentUser, Public, type JwtPayload } from '@mik3dev/nestjs-auth';

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthenticationService) {}

  @Public() // login, refresh and logout take no access token
  @Post('login')
  async login(/* @Body() credentials */) {
    const user = { id: '42' }; // after verifying the user's credentials
    return this.auth.issueSession(user.id, { amr: ['pwd'] });
    // { accessToken, tokenType: 'Bearer', expiresIn, jti, exp, sessionId, refreshToken, refreshExpiresIn }
  }

  // Body: { "refresh_token": "<token>" }
  @Public()
  @Post('refresh')
  @HttpCode(200)
  refresh(@Body('refresh_token') refreshToken: string) {
    return this.auth.refreshSession(refreshToken); // 401 on any token failure
  }

  @Public()
  @Post('logout')
  @HttpCode(204)
  async logout(@Body('refresh_token') refreshToken: string) {
    await this.auth.revokeSession(refreshToken); // unknown or malformed token: silent no-op
  }

  @Get('me') // protected by the global guard
  me(@CurrentUser() user: JwtPayload) {
    return user;
  }
}
```

`issueSession(subject, { amr, authTimeSec?, scope?, roles?, clientId?, audience?, loginId?, claims? })`: `amr` (RFC 8176) is required and non-empty; `scope` is a string or a list; `claims` are extra access-token claims and must be JSON values (string, finite number, boolean, null, arrays, plain objects; depth up to 32; at most 4 KiB as UTF-8 JSON), otherwise `Error('invalid claims')`. `clientId`, `audience` and `loginId` are for an issuer with several apps or APIs (see [Several clients and APIs](#several-clients-and-apis)). Only the service sets `iss`, `aud`, `sub`, `exp`, `iat`, `jti`, `amr`, `auth_time`, `scope`, `roles`, `client_id` and `sid`: one of those in `claims` throws, and so do `nbf`, `token_use` and `cnf` (reserved, never set). Invalid input, or an unknown option such as `role`, throws a plain `Error` (a programmer error, not a 401).

The result has what you need to keep a record of what was issued: `sessionId` (the same in every refresh, in `onAuthEvent` and in the store, where it is `familyId`), and `jti` and `exp` of the access token, which are what `revokeAccessToken` takes. It also has `scope`, as a string, when there is one. None of them grants anything.

Access tokens follow RFC 9068 (`typ: at+jwt`, `jti`). Its required `client_id` is there when you pass `clientId`.

- **Refresh tokens** are 32 random bytes in base64url (43 chars), single-use, and sliding: each refresh issues a successor that lives `refreshTokenExpiresIn`, capped by `sessionMaxAge` (absolute cap on the whole session, default none). The access token lifetime is also capped by the remaining `sessionMaxAge`, so no access token outlives the session deadline. A refresh with less than 1 s left to the deadline is a 401 and does not use the token up. Rate-limit the refresh endpoint (the library does not).
- **Session data is frozen at login** (`amr`, `auth_time`, `scope`, `roles`, `clientId`, `audience`, `loginId`, `claims`). A refresh re-issues the same data. After a role or password change call `revokeAllSessions(subject)` so users log in again.
- **Strict reuse detection.** Presenting an already-used refresh token, however old, revokes the whole session (family) and logs `Refresh token reuse detected` (warn). Two concurrent refreshes with the same token therefore log the user out: the client must serialize refreshes.
- **Failures.** Every token failure in `refreshSession` (malformed, unknown, expired, reused, revoked, past `sessionMaxAge`, presented by another client) is the same `401 Unauthorized`. Store and key-store errors propagate unchanged (not 401). The signing key is fetched before the token is consumed, so a key-store outage does not burn it; any later failure burns it and the user must log in again.
- `revokeAllSessions(subject)` revokes the sessions that exist at call time; a later login is unaffected.

#### Several clients and APIs

An issuer that serves several apps (clients) or APIs, such as an OAuth 2.1 authorization server, says at login who the session is for:

```typescript
import { Injectable } from '@nestjs/common';
import { AuthenticationService } from '@mik3dev/nestjs-auth';

@Injectable()
export class TokenService {
  constructor(private readonly auth: AuthenticationService) {}

  // The user is logged in, and your app has checked the client and the audience it asks for.
  login(userId: string, loginId: string) {
    return this.auth.issueSession(userId, {
      amr: ['pwd'],
      clientId: 'app-1', // claim client_id
      audience: 'https://api-1.example.com', // claim aud; default: the module's audience
      loginId, // claim sid: the login that several apps share
    });
  }

  // clientId may come straight from the request: anything but the client of the session is a 401
  refresh(refreshToken: unknown, clientId: unknown) {
    return this.auth.refreshSession(refreshToken, { clientId });
  }

  logout(refreshToken: unknown, clientId: unknown) {
    return this.auth.revokeSession(refreshToken, { clientId });
  }

  // client_credentials: no user, no refresh token, nothing stored
  machine(clientId: string) {
    return this.auth.issueAccessToken(clientId, { clientId, scope: 'reports:read' });
  }
}
```

- **The refresh token is bound to the client.** A session issued with `clientId` needs the same one on every refresh, and a session without one matches only a call without one. On a mismatch the answer is the usual 401, the token is not used up, the session stays alive, and `Refresh refused: client mismatch` is logged at warn (at most once every 30 s, without ids). The comparison is not authentication: when the client has a secret or a key, check it before you call.
- **A used token** presented by another client does not end the session of its owner. In any other case it is a replay and ends it, as always.
- **`revokeSession(token)` without the second argument** ends the session for whoever holds the token. With it, a mismatch does nothing.
- **`audience`** is one value per session. The issuer's own guard accepts only the module's `audience`, so a token for another API is refused there. If the client chooses the audience, check it against your own list first.
- **`loginId` is not `sessionId`.** A single sign-on login has one `loginId` and one session per app.
- **`issueAccessToken(subject, options?)`** takes the options of `issueSession`, with `amr` optional: without it the token has no `amr`, and has `auth_time` only if you pass `authTimeSec`. It returns `{ accessToken, tokenType, expiresIn, jti, exp, scope? }`. `sessionMaxAge` does not apply and no event is emitted. If the subject is a client id, make sure that it can never equal a user id.

To end every session of a login or of a client, add a method to your own store. It usually belongs in the same transaction as another change ("disable the client" and "end its sessions"), which only your app can open. With SQL, save `session.clientId` and `session.loginId` in columns, keep them when the token is used, so that a refresh in progress is caught too, and mark the families as revoked:

```sql
INSERT INTO revoked_families (family_id)
SELECT DISTINCT family_id FROM refresh_tokens WHERE login_id = $1 -- or client_id = $1
ON CONFLICT DO NOTHING;
```

`onAuthEvent` does not see these revocations, and access tokens already issued live until `exp`.

#### Logout window and access-token revocation

`revokeSession` and `revokeAllSessions` end refresh tokens only. **Access tokens stay valid until `exp`** (keep `accessTokenExpiresIn` short). To cut that window, configure a `revocationStore` and call `revokeAccessToken`:

```typescript
import { AuthenticationModule, MemoryTokenRevocationStore } from '@mik3dev/nestjs-auth';

AuthenticationModule.register({
  /* ... */
  revocationStore: new MemoryTokenRevocationStore(),
});

// in a logout handler behind the guard
await this.auth.revokeAccessToken(user); // user = request.user (needs jti and a finite exp)
await this.auth.revokeSession(refreshToken);
```

The `jti` stays denied until `exp` + 300 s, which covers any `clockToleranceSec`. The guards check the store on every request; if the store throws, or answers anything but `true` or `false`, the request is refused with a 503 and `Revocation check failed` is logged at warn (at most once every 30 s). Pass the same store (or one that sees the issuer's revocations) to `AuthenticationClientModule` for resource servers.

#### Stores

Both are ports. The library ships in-memory implementations; in production your app provides its own for the database it uses (Redis, SQL):

- `RefreshTokenStore`: `save`, `find`, `consume`, `revokeFamily`, `revokeSubject`. Only SHA-256 hashes of tokens are stored.
  - `consume` **must be atomic per hash**: of concurrent calls for one token, exactly one gets `ok` and the others `reused`.
  - `find` answers what `consume` would, and changes nothing, not even the time of last use. Only for a used token whose whole family has expired may the two differ (`reused` or `invalid`). It must see what `consume` sees, so read the primary and include used tokens. Return `familyExpiresAt` too, or a refresh in the last second of `sessionMaxAge` uses the token up. When the record has none, leave it out: `null` is refused. With a token that `find` misses, the client is compared only after `consume`: another client still gets a 401, but it has used the token up.
  - Store `session` whole, as one JSON value: a later minor version may add fields. Columns next to it, for your queries, are fine. If a store loses `session.audience`, a refresh turns a token for another API into one for the module's `audience`.
  - Keep the client of a used token and return it: `{ status: 'reused', familyId, subject, clientId }`.
  - A used token is `reused` while **any** token of its family has not expired, whatever its own expiry: a thief may hold that one. So keep used tokens until the whole family has expired, and prune a family only as a whole. Only a token that expired without being used is `invalid`. That is one small row per refresh for the life of the session: set `sessionMaxAge`, or a session that is always in use grows without limit.
- `TokenRevocationStore`: `revoke(jti, expiresAt)`, `isRevoked(jti, now)`.

`refreshTokenStore` defaults to `MemoryRefreshTokenStore`. There is no revocation store unless you configure one (`MemoryTokenRevocationStore` is exported for that). Both memory stores are **single-process**: with several instances, refresh tokens and revocations are not shared, and restarting loses every session. The module logs a warning at boot when `refreshTokenStore` is defaulted. Both stores prune at most once per 60 s (amortized, driven by the clock passed to `consume` / `isRevoked`). A used refresh token leaves a slim marker (family, subject, client, expiries, use time; no other session data) until every token of its family has expired, and for at least 5 minutes after use. So the memory refresh store holds one marker per refresh of every active session (e.g. a session of 30 d with a refresh every 15 min ≈ 2,900 small markers), and without `sessionMaxAge` there is no limit; use a shared store for long sessions or many users. A revoked session leaves a small tombstone until the family's latest token expiry, or 5 minutes after its latest use if that is later (it covers a successor still being saved). That in-flight grace is a fixed 5 minutes: a successor save stalled longer than that after the consume, on a revoked family, is stored live. Only a family revoked directly on the store while it has no stored token keeps its tombstone until a save (or restart). Use a shared store in production.

For a reference, see the [Postgres stores](https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/auth-server/src/storage/pg) of the example auth server and the [contract tests](https://github.com/mik3dev/nestjs-authentication-module/blob/main/examples/auth-server/src/storage/store.contract.ts) that any implementation should pass. Copy and run them: the compiler does not see a store in plain JavaScript or behind a cast, and a lost `audience` gives no error.

#### Audit events

`onAuthEvent` tells your app what happened to its sessions, so it can record it, alert or notify the user:

```typescript
import { AuthenticationModule, type AuthEvent } from '@mik3dev/nestjs-auth';

AuthenticationModule.registerAsync({
  imports: [AuditModule],
  inject: [AuditService],
  useFactory: (audit: AuditService) => ({
    /* ... */
    onAuthEvent: (event: AuthEvent) => audit.record(event),
  }),
});
```

| `type` | When | Fields besides `type` and `at` (epoch ms) |
|--------|------|-------------------------------------------|
| `session.issued` | `issueSession` | `sessionId`, `subject`, `amr` |
| `session.refreshed` | `refreshSession` | `sessionId`, `subject` |
| `session.revoked` | `revokeSession` ended a session (also when the logout sent a used token) | `sessionId`, `subject?` |
| `session.all_revoked` | `revokeAllSessions`, even if the subject had none | `subject` |
| `refresh.reused` | `refreshSession` got a used refresh token: possible theft. The library then revokes the session (no separate `session.revoked`) | `sessionId`, `subject?` |
| `access_token.revoked` | `revokeAccessToken` | `jti`, `subject?` |

- `sessionId` is the same from login to logout and grants nothing. It is the `familyId` that a `RefreshTokenStore` receives. Events never carry tokens, token hashes, custom claims or keys.
- `subject` is missing on `refresh.reused` (and on a logout with an already used token) when a custom `RefreshTokenStore` does not return `subject` with `status: 'reused'`. The bundled store does.
- The listener is **not awaited** and cannot fail a login: if it throws or rejects, the error is dropped and `Auth event listener failed` is logged at warn, at most once every 30 s. Handle errors inside it if you need them. Its synchronous part still runs inside the call, so keep it short.
- It is called without a `this`: pass `event => audit.record(event)`, not `audit.record`.
- Concurrent requests can repeat an event (two replays of one token) or deliver a `session.refreshed` after the session ended. Once a `sessionId` was revoked or reused, treat it as ended.
- Delivery is best effort: a process that dies right after a login may lose the event. If you need a guaranteed trail, write it in your own transaction.
- It runs in the async context of the request, so an `AsyncLocalStorage` (or `nestjs-cls`) gives it the IP or user agent.
- Failed logins, malformed refresh tokens, those that expired without being used, and guard 401 / 403 are not reported: your app already sees them. A used token is reported as `refresh.reused` also after its own expiry, while its session is alive.
- New types may appear in a minor version: give a `switch` over `type` a `default`.

### Keys, `keyStore` and rotation

Pass either `keys` or `keyStore`, not both.

- `keys`: `KeyInput[]`, each `{ privateKey?, publicKey?, alg?, status?, kid? }` with PEM or JWK JSON. `status` is `'active'` (default), `'next'` or `'retiring'`. At least one key must be `active`, at most one per algorithm, and it needs a `privateKey`. The first `active` key of the list signs the access tokens (see [Several algorithms](#several-algorithms-openid-connect)). `privateKey` can also be the bytes of a PEM. `next` and `retiring` keys only need a public key. `alg` is inferred from the key. `kid` defaults to the RFC 7638 thumbprint; set it only to match an existing provider kid. Duplicate keys (same `kid`) fail boot. A `retiring` key never keeps its `privateKey`.
- `keyStore`: any `KeyStore` (`getActiveSigningKey`, `getVerificationKeys`). Built in: `StaticKeyStore` (what `keys` uses) and `MemoryKeyStore`. `getVerificationKeys()` runs on **every** verified request, so a custom store (KMS, database) must be cheap and cached in memory. If it throws or returns an empty list, the request is refused with a 503 and `Key resolution failed` is logged at warn, at most once every 30 s (no token, key or error details).

The JWKS publishes `next`, `active` and `retiring` keys. The guards accept all of them.

#### Rotation runbook (`keys`, `StaticKeyStore`)

Static keys come from configuration, so a rotation is a sequence of deploys:

1. Add the new key with `status: 'next'` (public key is enough, but give the private key so the next deploy only flips statuses). Deploy.
2. Wait at least 15 minutes: a resource server caches the JWKS for up to 10 minutes and the endpoint is cached for 5 more (`Cache-Control: max-age=300`). Now every client knows the new key.
3. Promote the new key to `active` and set the old one to `retiring`. Deploy. New tokens are signed with the new key and already accepted everywhere.
4. Once `accessTokenExpiresIn` plus the largest `clockToleranceSec` of any verifier (resource servers set their own) has passed since the last issuer instance stopped signing with the old key (a rolling deploy ends later than it starts), remove the `retiring` key and deploy. Refresh tokens are opaque, not signed, so they do not depend on the key.

Do not rotate again within 15 minutes of step 1: a back-to-back rotation promotes a key that clients have not seen yet, which defeats the `next` pre-publication. Keep the rotation interval well above the client JWKS cache time.

Revocation: after you remove a key, resource servers may keep honouring it for up to `maxAgeMs` (10 min), and up to `maxStaleMs` (1 h) if the JWKS endpoint is unreachable. For a compromised key, also shorten token TTLs and redeploy the clients.

#### `MemoryKeyStore`

Create it in an async provider factory (CommonJS, the Nest 11 default, has no top-level `await`) and pass it to `registerAsync`, so rotation code can inject the same store:

```typescript
import { Global, Inject, Injectable, Module } from '@nestjs/common';
import { AuthenticationModule, MemoryKeyStore } from '@mik3dev/nestjs-auth';

@Global()
@Module({
  providers: [
    {
      provide: MemoryKeyStore,
      useFactory: () => MemoryKeyStore.generate({ gracePeriodMs: 7 * 24 * 3_600_000 }), // alg defaults to Ed25519
    },
  ],
  exports: [MemoryKeyStore],
})
export class KeysModule {}

export const auth = AuthenticationModule.registerAsync({
  imports: [KeysModule],
  inject: [MemoryKeyStore],
  useFactory: (keyStore: MemoryKeyStore) => ({
    keyStore,
    issuer: 'https://auth.example.com',
    audience: 'example-api',
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
  }),
});

@Injectable()
export class KeyRotationService {
  constructor(@Inject(MemoryKeyStore) private readonly keyStore: MemoryKeyStore) {}

  async rotate(): Promise<string> {
    // the `next` key becomes `active`, the old one `retiring` until gracePeriodMs passes
    return (await this.keyStore.rotate()).kid;
  }
}
```

Keys are generated at boot and live only in memory. They are lost on restart (every issued token becomes invalid) and are not shared between instances, so a multi-instance deployment would serve different JWKS from each. Use it for development, tests and single-instance services where that is acceptable; otherwise use `keys` or a KMS-backed `KeyStore`. Rotations must be at least 15 minutes apart, for the same reason as the static runbook: clients cache the JWKS. Refresh tokens are opaque (not signed), so only access tokens depend on the keys: set `gracePeriodMs` to at least `accessTokenExpiresIn` so tokens signed just before a rotation stay valid; this is not enforced.

#### Several algorithms (OpenID Connect)

A store can have one active key per algorithm. An OpenID Connect provider needs this: access tokens signed with Ed25519, ID tokens with `RS256`, and both keys in the same JWKS. The library signs the access tokens; you sign the ID tokens, with `signJwt` and the same store:

```typescript
import { MemoryKeyStore, signJwt } from '@mik3dev/nestjs-auth';

// The first algorithm is the default one: it signs the access tokens.
const keyStore = await MemoryKeyStore.generate({ alg: ['Ed25519', 'RS256'], gracePeriodMs: 7 * 24 * 3_600_000 });

const idKey = await keyStore.getActiveSigningKey('RS256');
const idToken = await signJwt(idKey, { sub: 'u1', nonce, token_use: 'id' }, {
  issuer: 'https://auth.example.com',
  audience: clientId,
  expiresIn: '5m',
});
```

- With static keys, build the store with `StaticKeyStore.create([...])` and pass it as `keyStore`: the first `active` key is the default. When you move to another algorithm, set the old key to `retiring` in the same deploy. If both stay `active`, boot does not fail and the first one of the list keeps signing: with several active keys the issuer logs at boot which one signs. Keep the order of the list stable if it comes from a database.
- `getActiveSigningKey(alg)` rejects when that algorithm has no active key. A store of your own must do the same, never answer with another algorithm.
- `MemoryKeyStore.rotate()` rotates every algorithm at once.
- Do not set `typ: 'at+jwt'` on an ID token: the default `JWT` is what makes the guards refuse it as an access token. A resource server with `allowGenericTyp` accepts `JWT`: there, `token_use: 'id'` and an `audience` of its own keep ID tokens out.

#### JWKS route

`AuthenticationModule` serves `GET /.well-known/jwks.json` (public, `Cache-Control: public, max-age=300`; `no-store` on the 500 of a key-store failure or of a store that returns no keys). `app.setGlobalPrefix()` applies to it like to any controller. API versioning does not: the path stays `/.well-known/jwks.json` with URI, header or media type versioning. If your app serves `/.well-known/jwks.json` itself, in any version, set `jwksRoute: false`. If an interceptor sets its own `Cache-Control` for this route, set it after `next.handle()`. `jwksRoute: false` removes the route: use it when a CDN or gateway serves the JWKS, or when the app already owns that path. With `registerAsync`, set it next to `useFactory` (Nest registers controllers before the factory runs; a factory that returns `jwksRoute` fails boot).

Resource servers with a `jwksUrl` still need the keys. To publish them from another path, share the store as in [`MemoryKeyStore`](#memorykeystore) and add your own controller:

```typescript
import { Controller, Get, Inject, Res } from '@nestjs/common';
import type { Response } from 'express';
import { MemoryKeyStore, Public, toPublicJwks, type PublicJwk } from '@mik3dev/nestjs-auth';

@Public()
@Controller('auth')
export class KeysController {
  constructor(@Inject(MemoryKeyStore) private readonly keyStore: MemoryKeyStore) {}

  @Get('keys')
  async keys(@Res({ passthrough: true }) response: Response): Promise<{ keys: PublicJwk[] }> {
    const jwks = toPublicJwks(await this.keyStore.getVerificationKeys());
    // After the read, not with @Header: that one also marks a 500 as cacheable.
    response.header('Cache-Control', 'public, max-age=300');
    return jwks;
  }
}
```

With static `keys`, build the store yourself: a provider with `useFactory: () => StaticKeyStore.create(keys)`, passed to the module as `keyStore` (instead of `keys`) and injected in the controller. The module's own store is not exported.

Read the store on every request and keep the cache at 5 minutes or less: a longer cache breaks the 15-minute wait of the rotation runbook.

#### Post-quantum signing (ML-DSA-65)

Opt-in on the issuer: use a key with `alg: 'ML-DSA-65'` (PEM or `AKP` JWK) in `keys`, or `MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs })`. Ed25519 stays the default.

- **Node >= 24.7.0 (OpenSSL >= 3.5) on the issuer and on every resource server before you rotate.** A client on an older Node cannot verify ML-DSA tokens; clients accept `ML-DSA-65` by default, so restrict `algorithms` only to opt out.
- Tokens are about 4.7 KB or more: use the `Authorization` header. With a cookie extractor the issuer logs a boot warning (`ML-DSA-65 access tokens are about 4.7 KB or more, above the 4096-byte cookie limit; prefer the Authorization header`).
- Migration with `StaticKeyStore`: add the ML-DSA key as `status: 'next'` and deploy; once every client has refreshed its JWKS (>= 15 minutes, see the runbook above) and runs Node >= 24.7, promote it to `active` and set the old key `retiring`.
- To get the post-quantum guarantee after migrating, remove the classical keys from the issuer and set `algorithms: ['ML-DSA-65']` on clients. Until then, a classical key that is still published can be used by a quantum attacker to forge tokens.
- A client with `jwksUrl` on a Node without ML-DSA skips the ML-DSA key (its tokens get 401, the other keys keep working) and logs a warn once per JWKS refresh: `JWKS refresh failed: ML-DSA-65 key skipped: requires Node >= 24.7.0` (the `RemoteJwks` `onRefreshError` signal).
- On Node 24.7.x the first ML-DSA sign or verify prints an `ExperimentalWarning` (Node's WebCrypto ML-DSA is experimental).

## Resource server

```typescript
import { AuthenticationClientModule } from '@mik3dev/nestjs-auth';

AuthenticationClientModule.register({
  jwksUrl: 'https://auth.example.com/.well-known/jwks.json', // or keys: [{ publicKey: '<PEM>' }]
  issuer: 'https://auth.example.com',
  audience: 'orders-api',
});
```

`registerAsync` takes the same `imports` / `inject` / `useFactory` shape as above.

```typescript
@Get('orders') // protected by the global guard
orders(@CurrentUser('sub') userId: string) {}
```

By default the resource server accepts only tokens with header `typ: at+jwt` and the claims `sub`, `exp`, `iat` and `jti`. Any other `typ` is rejected. To also accept tokens from a third-party issuer, pass `allowGenericTyp: true`: `typ` may then be `at+jwt`, `JWT` or missing, and `iat` / `jti` are optional (type-checked when present; the revocation check is skipped for tokens without `jti`). Generic mode also requires a present `token_use` to be `access`: `'id'`, `'refresh'` or anything else is rejected, and an absent `token_use` passes. So an ID token without `token_use` but with a matching `aud` is still accepted: configure `audience` so ID tokens cannot match. `iss`, `aud`, `sub`, `exp` and the signature are always checked.

#### Remote JWKS behaviour

- The whole key set is cached for 10 minutes and refetched at most once every 30 seconds, so tokens with random `kid`s cannot exhaust the JWKS budget and lock out valid users.
- Known keys are served while a stale set refreshes in the background. If a refresh fails, the cached keys stay in use and a warning (`JWKS refresh failed: ...`) is logged. The same warning is logged when the very first fetch fails (wrong or unreachable URL), and tokens are answered with 503 meanwhile.
- **Fail closed after 1 hour.** If no refresh succeeds for `maxStaleMs` (1 h), the cached set is dropped and every token is refused with a 503 until a refresh works. Blocking the endpoint cannot keep a revoked or compromised key valid forever.
- Fetches time out after 5 s, the body is capped at 64 KiB, redirects are refused, and keys with private members, no `kid`, a duplicate `kid` or an unsupported algorithm are skipped.
- **JWKs without `alg` are skipped**, as are JWKs with `use` other than `sig` or `key_ops` without `verify`, and RSA keys with a public exponent that is even or below 65537. Some providers (for example Microsoft Entra ID) omit `alg` from their JWKS. For those issuers use local `keys` with each provider key's `kid`, because their kids are not our thumbprints:

  ```typescript
  AuthenticationClientModule.register({
    keys: [{ publicKey: providerKeyPem, alg: 'RS256', kid: '<provider kid>' }],
    issuer: 'https://login.microsoftonline.com/<tenant>/v2.0',
    audience: '<app id>',
    allowGenericTyp: true,
  });
  ```

  Update the list when the provider rotates its keys.
- Tokens must carry a `kid` and a header `alg` that is in `algorithms`; a key is only used with the `alg` it was published for.

Restrict the accepted algorithms with `algorithms: ['ES256']` when you know what the issuer uses.

## Protecting routes

Each module installs a **global guard that is on by default**: every route needs a valid access token unless it is marked `@Public()`. A failed check is `401 Unauthorized` (no token, bad token, `validateUser` said no) or `403 Forbidden` (authenticated but not allowed: roles, scopes, `amr` or CSRF). Responses never say which requirement failed. If the keys or the `revocationStore` cannot be read, the token cannot be checked and the request is refused with `503 Service Unavailable`: the token may be good, so the client should retry later, not log the user out.

Over HTTP, a 401 from the guards carries the `WWW-Authenticate` header that [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3) asks for: `Bearer realm="api"` when the request brought no token, and `Bearer realm="api", error="invalid_token"` when it brought one that was refused. It never says why. A header that your app has already set, for example in `validateUser` to ask for a second factor, is kept. GraphQL and socket.io answers do not have it, and neither do the 401s thrown in your handlers and services, such as the one of `refreshSession`. A guard of yours that catches our 401 and lets the request in (optional login, for example) leaves the header on that response; it is harmless there.

```typescript
import { Controller, Get, Post } from '@nestjs/common';
import { CurrentUser, Public, Roles, type JwtPayload } from '@mik3dev/nestjs-auth';

@Controller()
export class AppController {
  @Public() // no token needed (also works on a whole controller)
  @Get('health')
  health() { return { ok: true }; }

  @Get('me') // closed by default
  me(@CurrentUser() user: JwtPayload) { return user; }

  @Roles('admin')
  @Post('users')
  create() {}
}
```

The pipeline, in order: `@UseClientAuth()` / `@UseIssuerAuth()` marker (global guard only), `@Public()` check, context (HTTP, GraphQL or socket.io), token extraction and verification, CSRF (cookie tokens only), `validateUser`, authorization decorators, then the user is stored (`request.user`; per message on socket.io and per operation on `graphql-ws`, see [Contexts](#contexts)).

- `@Public()` cannot be combined with `@Roles()`, `@Scopes()`, `@RequireAmr()`, `@UseClientAuth()` or `@UseIssuerAuth()`: on one method, on one class, or on a class and any of its methods, in either decorator order. Combining them throws `@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth` when the class loads, also when one of them comes from a base class (for example `@Public()` on a base class and `@Roles()` on a subclass method). `@Public()` on a class makes every method public. At runtime the guard ignores `@Public()` (even inherited) on any route that has `@Roles()`, `@Scopes()`, `@RequireAmr()` or a `@UseClientAuth()` / `@UseIssuerAuth()` marker: such a route is always authenticated and authorized.
- A decorator that **wraps** the handler (replaces the method with a new function) placed above `@Roles()`, `@Scopes()`, `@RequireAmr()` or `@Public()` drops their metadata, because Nest reads it from the final function. Put such decorators below the auth decorators, or copy the metadata onto the wrapper.
- Use `@Roles()`, `@Scopes()` and `@RequireAmr()` at most once each on a method or a class. A second one of the same kind throws when the class loads (`@Scopes() can be applied only once to a method or a class: put every value in one @Scopes() (all of them are needed)`), also through `applyDecorators`.
- These decorators go on classes and methods only: on a getter, setter, property or parameter they throw `<decorator> can only decorate methods or classes` (for example `@Roles() can only decorate methods or classes`) when the class loads.
- GraphQL subscriptions are always denied (401), even where the global guard is on, unless the resolver is `@Public()`.
- `globalGuard: false` (an option of either module) turns the global guard into a no-op. Then protect routes yourself with `@UseGuards(JwtAuthGuard)` (issuer tokens) or `@UseGuards(JwtClientAuthGuard)` (resource-server tokens).
- With a global guard of your own, ask `isPublic(reflector, context)` which routes are open (see [A global guard of your own](#a-global-guard-of-your-own)).
- **Per-route guards ignore `@Public()`.** They always run the full pipeline.
- Do not stack `@UseGuards(JwtAuthGuard)` on a route that the same module's global guard already protects: the pipeline would run twice (two verifications, two revocation checks, two `validateUser` calls). The global guard does not reach NestJS 11 gateways or (by default) microservice handlers; see [Contexts](#contexts).

### A global guard of your own

An app that authenticates its own routes in another way, for example with browser sessions, sets `globalGuard: false` on every module of this library that it registers, and adds a guard of its own as `APP_GUARD`. `isPublic(reflector, context)` tells it which routes are open, with the same answer as the library's global guard. That includes the JWKS route.

Your guard runs before the library's per-route guards, so it must let the routes through that take an access token, or they answer 401 even with a valid one. Mark them with one decorator that also adds the guard (`BearerAuth` below): the mark without the guard would leave the route open.

```ts
import {
  applyDecorators,
  type CanActivate,
  type ExecutionContext,
  Injectable,
  SetMetadata,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { isPublic, JwtAuthGuard } from '@mik3dev/nestjs-auth';

const BEARER = 'app:bearer';
/** For routes that take an access token: the library's guard checks them, not SessionGuard. */
export const BearerAuth = () => applyDecorators(SetMetadata(BEARER, true), UseGuards(JwtAuthGuard));

@Injectable()
export class SessionGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    if (isPublic(this.reflector, context)) return true;
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(BEARER, targets)) return true;
    // Your own check goes here.
    throw new UnauthorizedException();
  }
}
```

`BearerAuth` is for tokens of your own issuer. For the others, change what goes next to the mark, and never combine two of them on one route:

- In a resource server, use `UseGuards(JwtClientAuthGuard)`: `JwtAuthGuard` fails to boot without `AuthenticationModule`.
- `@UseClientAuth()` and `@UseIssuerAuth()` routes need the mark too: `applyDecorators(SetMetadata(BEARER, true), UseClientAuth())`.

`isPublic` is `false` where `@Roles()`, `@Scopes()`, `@RequireAmr()`, `@UseClientAuth()` or `@UseIssuerAuth()` applies, even with an inherited `@Public()`. It only says whether a route is open: your guard does not enforce `@Roles()`, `@Scopes()` or `@RequireAmr()`; the library's guards do.

### Issuer and resource server in one app

Both modules install a global guard, and both on in one app fails at `app.init()` (or `listen()`) with `AuthenticationModule and AuthenticationClientModule both install the global guard; set globalGuard: false on one of them`. Keep it on for the module whose tokens most routes use and set `globalGuard: false` on the other:

```typescript
import { Controller, Get, Module } from '@nestjs/common';
import {
  AuthenticationClientModule,
  AuthenticationModule,
  CurrentUser,
  Roles,
  UseClientAuth,
} from '@mik3dev/nestjs-auth';

@Module({
  imports: [
    AuthenticationModule.register({ /* ... */ }),                          // global guard on
    AuthenticationClientModule.register({ /* ... */, globalGuard: false }), // per-route guard only
  ],
})
export class AppModule {}

@Controller('orders')
export class OrdersController {
  // Tokens checked by the resource server (for example a remote JWKS).
  // The marker skips the issuer's global guard and runs JwtClientAuthGuard.
  @UseClientAuth()
  @Roles('admin')
  @Get()
  list(@CurrentUser('sub') owner: string) {}
}
```

`@UseClientAuth()` authenticates a route (or controller) with the resource-server module: it adds `@UseGuards(JwtClientAuthGuard)` and makes the **issuer's** global guard skip the route. `@UseIssuerAuth()` is the reverse (`JwtAuthGuard`, and the client's global guard skips). A global guard skips only a marker that names the other module; on a route marked for its own module it runs as usual (so do not add `@UseIssuerAuth()` under the issuer's global guard: the pipeline would run twice). Markers combine with `@Roles()`, `@Scopes()` and `@RequireAmr()` and throw with `@Public()` at class load. A method marker that differs from its class marker (or a base class marker), or both markers on one method, throws `@UseClientAuth() and @UseIssuerAuth() cannot be combined` at class load.

### Authorization decorators

| Decorator | Claim | Rule |
|---|---|---|
| `@Roles('a', 'b')` | `roles` (string array) | any of the listed roles |
| `@Scopes('x', 'y')` | `scope` (space-separated string) | all of the listed scopes |
| `@RequireAmr('mfa')` | `amr` (string array) | any of the listed methods |

Different decorators on one route combine with AND. A method-level decorator **overrides** a class-level one of the same kind; it does not merge with it. A missing or malformed claim fails. Failure is `403 Forbidden`. The decorators read the verified token payload, not the object returned by `validateUser`. A decorator without values throws when the class loads.

**These decorators only mark metadata. On a route that no guard runs on (global guard off and no `@UseGuards(...)`), `@Roles()`, `@Scopes()` and `@RequireAmr()` protect nothing.**

### Token sources and cookies

By default HTTP and GraphQL read `Authorization: Bearer <jwt>` (`fromBearerHeader`) and socket.io reads the handshake (`fromSocketIoHandshake`: `handshake.auth.token`, else the handshake's Bearer header). Pass `extractors` (either module) to change that; the first extractor that finds a token wins.

```typescript
import { AuthenticationModule, fromBearerHeader, fromCookie } from '@mik3dev/nestjs-auth';

AuthenticationModule.register({
  /* ... */
  extractors: [
    fromBearerHeader,
    fromCookie('at', { allowedOrigins: ['https://app.example.com'] }),
  ],
});
```

**Explicit `extractors` replace the defaults in every context.** If you also use socket.io, add `fromSocketIoHandshake` to the list yourself.

`fromCookie(name, options?)` reads the `Cookie` header itself (no `cookie-parser`; `request.cookies` is ignored, so Express and Fastify behave the same). No cookie, a duplicate cookie of that name, or a value outside the token charset is no token. For a token from a cookie the guard runs a CSRF origin check:

- `GET`, `HEAD` and `OPTIONS` pass, except a GraphQL mutation, which is always checked. Every other method needs `Sec-Fetch-Site: same-origin`, or an `Origin` header exactly equal to an entry of `allowedOrigins`. Everything else is `403` (`Origin: null`, `same-site` / `cross-site`, both headers missing). Non-browser clients should use Bearer.
- `allowedOrigins` entries must be exact canonical origins: `https://app.example.com`, no path, trailing slash, wildcard or default port (`new URL(o).origin === o`; http and https only; IDN in punycode). Anything else, a list with holes included, throws `invalid allowed origin` when `fromCookie` is called.
- `csrf: false` turns the check off. Only do that if the cookie is `SameSite=Strict` or you have another CSRF defence.
- A cookie extractor with CSRF on and no `allowedOrigins` boots, with a warning (`Cookie extractor without allowedOrigins: browsers that do not send Sec-Fetch-Site will be refused`) logged at `app.init()` / `listen()`.
- A **Bearer token is never CSRF-checked.** A cookie-borne token on a **socket.io handshake is always CSRF-checked**, whatever the method, because browsers do not apply the same-origin policy to WebSockets.
- Both the routed method (`request.method`) and the original one (`request.originalMethod`, when present) must be safe, so a method-override middleware cannot turn a `POST` into a safe-looking `GET` or the reverse. No method at all is not safe.

**Only an extractor returned by `fromCookie` and passed directly in `extractors` is CSRF-checked.** A wrapped one, or a custom extractor that reads a cookie (for example `req => req.cookies?.at`), gets no CSRF protection.

#### CSRF check for your own forms

The check above only covers access tokens in a cookie. Routes that work with a cookie of your own (a login form, a console with browser sessions) get the same rule from `CsrfGuard`:

```ts
import { Controller, Post, UseGuards } from '@nestjs/common';
import { CsrfGuard } from '@mik3dev/nestjs-auth';

@UseGuards(new CsrfGuard({ allowedOrigins: ['https://app.example.com'] }))
@Controller('login')
export class LoginController {
  @Post()
  login() {}
}
```

- For the whole app, register it as `{ provide: APP_GUARD, useValue: new CsrfGuard({ allowedOrigins }) }`. It then also refuses non-browser clients, which send neither header: exempt routes such as a token endpoint in a subclass that returns `true` for them and calls `super.canActivate(context)` for the rest.
- Without `allowedOrigins`, only `Sec-Fetch-Site: same-origin` passes. List the app's own origin too, for browsers that do not send that header.
- It covers HTTP and GraphQL queries and mutations. Mutations, and everything over a WebSocket (`graphql-ws`), are checked whatever the method. GraphQL subscriptions and other contexts are refused.
- **socket.io: it checks each message, not the connection.** A page of another site can still connect with the user's cookie and receive what the server sends, so refuse foreign origins in the [`allowRequest`](https://socket.io/docs/v4/server-options/#allowrequest) option of socket.io. On NestJS 11 an `APP_GUARD` does not reach gateways: put `@UseGuards(new CsrfGuard({ allowedOrigins }))` on each one.
- It authenticates nobody, and `@Public()` does not turn it off.

Set the cookie yourself; the library only reads it. Use `HttpOnly`, `Secure` and `SameSite`, and prefer a `__Host-` name (for example `__Host-at`: `Secure`, `Path=/`, no `Domain`), which blocks cookie tossing from sibling subdomains and login CSRF. `GET`, `HEAD` and `OPTIONS` are CSRF-exempt, including GraphQL `GET` queries: keep `GET` handlers free of side effects, and make the GraphQL server refuse mutations over `GET` (the guards check their origin, but only for cookie tokens and `CsrfGuard`).

### `validateUser`

```typescript
AuthenticationModule.register({
  /* ... */
  validateUser: async (payload, context) => {
    const user = await users.findById(payload.sub);
    return user?.active ? { ...payload, name: user.name } : false;
  },
});
```

Runs after the token and CSRF checks and before the authorization decorators. It receives a frozen deep copy of the payload (mutating it throws in strict mode and never changes what the decorators check). Return an object to make it `request.user`, `true` to keep the payload, or a falsy value for `401`. A non-object truthy value, or a throw, is not a 401: an `HttpException` keeps its status and anything else is a 500. Authorization decorators still check the **verified payload**, so `validateUser` cannot widen access by returning different roles. They read the token's claims, not the object `validateUser` returns: after a role or password change in your database, call `revokeAllSessions` so old tokens stop carrying the old claims.

### Contexts

| Context | Token read from | User stored in | Notes |
|---|---|---|---|
| HTTP (Express, Fastify) | `request` | `request.user` | |
| GraphQL | `req` of the GraphQL context | `req.user`; on `graphql-ws` per operation (`@CurrentUser()`), `req.user` = last verified of the connection | Configure `context: ({ req }) => ({ req })`, or with `graphql-ws` `context: ({ req, extra }) => ({ req: req ?? extra?.request })`: there the token is read from the headers of the upgrade request. For a token in `connectionParams`, keep the first form and pass an extractor of your own that reads `req.connectionParams`. Without a token the guard answers 401. If your `context` builds `req` itself for HTTP, copy `method` too: without it `req` is treated as a `graphql-ws` connection. GraphQL subscriptions are denied (401), not supported. On `graphql-ws` `@CurrentUser()` does not return a user your app sets on `req` itself (connect hook or context function): read `req.user` from the GraphQL context. |
| socket.io | `client.handshake` | per message (`@CurrentUser()`); `client.data.user` = last verified | On **NestJS 12** the global guard covers `@SubscribeMessage` handlers: each message is verified from the handshake (CSRF always checked for cookie tokens). **On NestJS 11 global guards (any `APP_GUARD`, this one included) never run on gateways**, so a gateway without its own guard is open: add `@UseGuards(JwtAuthGuard)` (or `JwtClientAuthGuard`) to every gateway on Nest 11. Per-route guards ignore `@Public()`, so put public handlers in a separate gateway without the guard. On Nest 11 with the global guard on, boot logs one warning naming every gateway with a message handler that is neither `@Public()` nor behind `JwtAuthGuard` / `JwtClientAuthGuard` (class or method `@UseGuards`; another guard, such as a throttler, does not count). If the Nest version cannot be read, it warns too. On Nest 12 add `@UseGuards` only with the global guard off (with it on the pipeline would run twice). A denial throws and refuses the message: when the app has `@nestjs/websockets` (the optional peer; any app with gateways has it) the guard throws `WsException('Unauthorized')`, `WsException('Forbidden')` or `WsException('Service Unavailable')`, which Nest's `BaseWsExceptionFilter` sends to the client as an `exception` event (an HTTP exception there would be reported as `Internal server error`). The library loads `@nestjs/websockets` from your app at the first denial and falls back to the HTTP exceptions if it is not installed. Bundling your app with plain esbuild or webpack? Mark `@nestjs/websockets` as external (as you do for other optional Nest packages), or the bundler will try to resolve it. **Guards do not run on `handleConnection`**: a client can connect unauthenticated, so apps that must refuse such connections do it themselves (for example disconnect in `handleConnection`). Authenticate there yourself; a helper is a follow-up. `@CurrentUser()` is **per message**: it returns the user verified for that message (matched by the message payload object), so a concurrent message on the same socket, a `@Public()` message, or a message whose payload is not an object (a string or number) gets `undefined`. `client.data.user` is the **last verified user of the connection**, not proof for the current message: each verified message overwrites it (including a user your `handleConnection` set), and a failed message removes it if this library stored it (never a user your app set). |
| RPC / microservices, raw `ws` | not supported | | **Global guards do not run on a connected microservice by default** (NestJS 11 and 12): `connectMicroservice()` gives it its own config, so `@MessagePattern` / `@EventPattern` handlers are open unless you pass `{ inheritAppConfig: true }` or add guards yourself. Where the guard does run, it denies with 401 unless the route is `@Public()`. `@CurrentUser()` is always `undefined` in RPC. |

`@CurrentUser()` returns the stored user, or `undefined` on a route without a guard; `@CurrentUser('sub')` returns one property (own properties only).

## Sealed secrets and passwords (`/envelope`, `/password`)

Two subpath entries wrap the framework-agnostic packages as global Nest modules:

| Import | Module | Needs |
|---|---|---|
| `@mik3dev/nestjs-auth/envelope` | `EnvelopeModule`, `ENVELOPE`, `@InjectEnvelope()` | [`@mik3dev/auth-envelope`](../auth-envelope), Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM) |
| `@mik3dev/nestjs-auth/password` | `PasswordModule`, `PasswordService`, `PasswordQueueFullError` | [`@mik3dev/auth-password`](../auth-password), Node >= 24.7.0 (`crypto.argon2`) |

Both packages are **optional peers**: install the one a subpath needs. The root entry (`@mik3dev/nestjs-auth`) imports neither, so apps that do not use the subpaths keep running on Node >= 22.12 without them.

```bash
pnpm add @mik3dev/auth-envelope @mik3dev/auth-password
```

Both modules are global (inject them anywhere without `imports`) and can be registered once per application, like the auth modules.

Types resolve under `moduleResolution` `node16` / `nodenext` / `bundler` and also under classic `node` (node10), through `typesVersions`; no extra TypeScript setting is needed.

Keep **one copy** of `@mik3dev/auth-envelope` in the dependency tree (dedupe the peer). With two copies, `instanceof EnvelopeError` across them is false. Detect an open failure by `err.message === 'envelope open failed'`, or, with a single copy, by `instanceof EnvelopeError` using the class re-exported from `@mik3dev/nestjs-auth/envelope`.

### `EnvelopeModule`

`EnvelopeModule.register({ keks })` or `EnvelopeModule.registerAsync({ imports?, inject?, useFactory })` provides the frozen `Envelope` from `createEnvelope` under the `ENVELOPE` token (`@InjectEnvelope()` is `@Inject(ENVELOPE)`). Options are validated by `createEnvelope` (constant `invalid envelope options`); see [`@mik3dev/auth-envelope`](../auth-envelope) for KEK modes, rotation (`needsRewrap` / `rewrap`) and contexts.

Prefer `registerAsync` for KEKs: `register()` keeps your options object (the KEK bytes) alive in a closure for the life of the app. It is never a DI provider, but the factory form lets the KEKs come from your secret manager at boot instead of a module-level constant.

```ts
import { EnvelopeModule } from '@mik3dev/nestjs-auth/envelope';

EnvelopeModule.registerAsync({
  useFactory: async () => ({
    keks: [{ id: 'k1', mode: 'aes-kw', key: await loadKekFromSecretManager('k1'), current: true }],
  }),
});
```

Return the KEK bytes un-zeroed: `createEnvelope` copies them when the module is built, so a `finally { key.fill(0) }` in the factory would run first and leave an all-zero KEK (rejected as `invalid envelope options`). After `createEnvelope` has copied them, `registerAsync` zeroes every `Buffer` / `Uint8Array` `key` / `secretKey` in the factory's result (never `publicKey`), also when boot fails and also for arrays from another realm (`vm` context). `register()` never mutates its input.

`registerAsync({ zeroSecrets })` (default `true`; anything but a boolean fails boot with `invalid envelope options` before your factory runs): `false` leaves the factory result untouched. Set it to `false`, or return a fresh copy (`Buffer.from(buf)`), when the factory returns a buffer that something else keeps using: a `ConfigService` value, a `useValue` constant or a cached `Buffer` would otherwise be zeroed under it after boot. Only byte inputs are zeroed: a string KEK (for example base64url) is immutable and is never zeroed, so prefer `Buffer` / `Uint8Array` inputs.

If your factory throws after it has opened a secret (for example a second `open()` fails), the opened buffers never reach the module and are not zeroed. Open last, or catch, zero and rethrow:

```ts
useFactory: async (envelope: Envelope) => {
  const opened: Buffer[] = [];
  try {
    const pepper = await envelope.open(process.env.PEPPER_SEALED!, 'boot:password-pepper:p1');
    opened.push(pepper);
    const other = await envelope.open(process.env.OTHER_SEALED!, 'boot:other:v1'); // may throw
    opened.push(other);
    return { /* ... uses pepper and other ... */ };
  } catch (err) {
    for (const buf of opened) buf.fill(0); // every buffer opened so far
    throw err;
  }
},
```

#### Threat model

`ENVELOPE` is a global provider. Any module in the app, including third-party ones (`ModuleRef.get(ENVELOPE, { strict: false })`), can call `open()` on anything sealed by this keyring if it knows the context string, and the KEKs stay in process memory for the life of the app. Sealing protects values at rest (env, config, database), not against code running in your process.

- Never pass request-controlled sealed values or contexts to `open()`: that turns the keyring into a decryption oracle for whoever can send requests.
- Use purpose-prefixed contexts so one purpose cannot be opened as another: `boot:signing-key:main` for boot secrets, `data:<table>.<col>` for row data, and so on. The context is bound into the AAD, so a value sealed for `data:users.totp` does not open under `boot:signing-key:main`.
- If the runtime does not need the boot KEK, open boot secrets with a local `createEnvelope` inside the factory and keep that KEK out of `EnvelopeModule`, so nothing else in the process can reach it:

```ts
import { createEnvelope, type Envelope } from '@mik3dev/auth-envelope';
import { AuthenticationModule, StaticKeyStore } from '@mik3dev/nestjs-auth';

AuthenticationModule.registerAsync({
  useFactory: async () => {
    const kek = await loadBootKek(); // a Buffer / Uint8Array
    let boot: Envelope;
    try {
      boot = createEnvelope({ keks: [{ id: 'boot', mode: 'aes-kw', key: kek, current: true }] });
    } finally {
      kek.fill(0); // createEnvelope copies the KEK synchronously
    }
    const key = await boot.open(process.env.SIGNING_KEY_SEALED!, 'boot:signing-key:main');
    try {
      return {
        // Import it here, not with `keys`: the module would read those after the zeroing below.
        keyStore: await StaticKeyStore.create([{ privateKey: key }]),
        issuer: 'https://auth.example.com',
        audience: 'api',
        accessTokenExpiresIn: '15m',
        refreshTokenExpiresIn: '7d',
      };
    } finally {
      key.fill(0);
    }
  },
});
```

`boot` is local to the factory and unreachable from DI once it returns. `EnvelopeModule` then holds only the KEKs the application needs at runtime.

#### Sealed issuer signing key

Open the sealed key in the issuer's `registerAsync` factory. All modules are global, so `inject: [ENVELOPE]` works without `imports`; a missing `EnvelopeModule` fails boot with Nest's unresolved-dependency error.

```ts
import { AuthenticationModule, StaticKeyStore } from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';

AuthenticationModule.registerAsync({
  inject: [ENVELOPE],
  useFactory: async (envelope: Envelope) => {
    const key = await envelope.open(process.env.SIGNING_KEY_SEALED!, 'boot:signing-key:main');
    try {
      return {
        // Import it here, not with `keys`: the module would read those after the zeroing below.
        keyStore: await StaticKeyStore.create([{ privateKey: key }]),
        issuer: 'https://auth.example.com',
        audience: 'api',
        accessTokenExpiresIn: '15m',
        refreshTokenExpiresIn: '7d',
      };
    } finally {
      key.fill(0);
    }
  },
});
```

Sealing protects the key at rest (in env vars, config or a database), not in memory: the issuer keeps its private key in memory (in its key store) for as long as it runs, because it signs with it. Passing the opened bytes avoids a PEM string, which could not be zeroed, and `key.fill(0)` then clears them. Do not return the buffer in `keys`: the factory zeroes it before the module imports it, and boot fails.

### `PasswordModule`

`PasswordModule.register({ hasher?, policy?, breachCheck? })` or `PasswordModule.registerAsync({ imports?, inject?, useFactory })` provides `PasswordService`, injected by class:

| Method | |
|---|---|
| `hash(password)`, `verify(hash, password)`, `needsRehash(hash)`, `verifyDummy(password)` | The argon2id hasher (see [`@mik3dev/auth-password`](../auth-password)) |
| `verifyAndRehash(hash, password)` | `{ ok: false }` on a mismatch; `{ ok: true, newHash }` when `needsRehash(hash)` is true (weaker params, short salt / tag, non-current pepper), else `{ ok: true }`. Also without `newHash` when the queue is full by then (`maxQueue`) |
| `check(password)` | The policy result (`PasswordCheckResult`), with the HIBP check when `breachCheck` is set |
| `policy` | `{ minLength, maxLength }` in force, defaults included: use it in messages and hints |
| `generatePassword(options?)`, `generatePassphrase(options?)` | Random passwords / EFF passphrases. Not checked against `policy`: see [Generators](../auth-password#generators) |

- `hasher` and `policy` go to `createPasswordHasher` and `checkPassword`. Unknown top-level keys fail boot (only `hasher`, `policy`, `breachCheck`), and so do unknown keys next to `useFactory`.
- `hasher: { maxQueue: 100 }` limits how many hashes may wait; by default there is no limit. See [Full password queue](#full-password-queue).
- The default policy asks for at least 15 characters. With a second factor, `policy: { minLength: 8 }` is enough.
- Policy options are snapshotted at boot (arrays copied and frozen), and validated there with one `checkPassword` call that makes no network request, so a bad policy fails boot, not the first signup.
- `breachCheck` is **off** by default (no network call). `breachCheck: {}` enables the HIBP k-anonymity check with its defaults (fail-open: a HIBP outage lets the password through; set `failClosed: true` to refuse instead). Its options go to `hibpBreachChecker`, built once at boot. An empty response counts as a failure, and `timeoutMs` is at most 2147483647.
- The resolved options (with the pepper) are not kept as a DI provider. The hasher keeps its own copy of the pepper, which it needs.

#### Full password queue

Argon2 runs a few at a time and the rest wait. With `maxQueue` set, one call too many rejects with `PasswordQueueFullError` instead of waiting. Nest would answer it with a 500, so map it to a 503 once for the whole app:

```ts
import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  Module,
  type NestInterceptor,
  ServiceUnavailableException,
} from '@nestjs/common';
import { APP_INTERCEPTOR } from '@nestjs/core';
import { PasswordQueueFullError } from '@mik3dev/nestjs-auth/password';
import { catchError, type Observable } from 'rxjs';

@Injectable()
export class PasswordQueueFullInterceptor implements NestInterceptor {
  intercept(_context: ExecutionContext, next: CallHandler): Observable<unknown> {
    return next.handle().pipe(
      catchError((error: unknown) => {
        throw error instanceof PasswordQueueFullError ? new ServiceUnavailableException() : error;
      }),
    );
  }
}

@Module({ providers: [{ provide: APP_INTERCEPTOR, useClass: PasswordQueueFullInterceptor }] })
export class PasswordQueueModule {}
```

It covers HTTP routes and GraphQL resolvers, not a password checked in a guard: catch the error there. The password was not checked, so do not answer 401 or count a failed login. If the queue fills up after `verifyAndRehash` has verified the password, the login goes on without a `newHash`, and a later one upgrades the hash. How to choose the number: [Limiting the queue](../auth-password#limiting-the-queue).

#### Sealed pepper

Prefer `registerAsync` for peppers: `register()` keeps your options object (the pepper bytes) alive in a closure for the life of the app. It is never a DI provider, but the factory form lets the pepper come from your secret manager (or `ENVELOPE`) at boot instead of a module-level constant.

Open the sealed pepper in the `registerAsync` factory and **return the opened buffer without zeroing it yourself**: a `finally { secret.fill(0) }` in the factory runs before the hasher copies it, and the app would hash with an all-zero pepper (`@mik3dev/auth-password` rejects an all-zero pepper, so boot fails instead). After the hasher copies them, the module zeroes every `Buffer` / `Uint8Array` pepper secret in the factory's result (also arrays from another realm), also when boot fails. `register()` never mutates its input.

`registerAsync({ zeroSecrets })` works as on `EnvelopeModule`: default `true`, a non-boolean fails boot with `invalid password module options` before your factory runs, and `false` leaves the factory result untouched. Set `false` (or return a fresh copy) when the buffer comes from a `ConfigService`, a `useValue` constant or a cache that is used again, or it is zeroed under you. A string pepper is never zeroed; prefer byte inputs. If the factory throws after `open()`, zero the opened buffer yourself (open last, or catch, zero, rethrow; see the example under `EnvelopeModule`).

```ts
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';

PasswordModule.registerAsync({
  inject: [ENVELOPE],
  useFactory: async (envelope: Envelope) => ({
    hasher: {
      peppers: [
        {
          id: 'p1',
          secret: await envelope.open(process.env.PEPPER_SEALED!, 'boot:password-pepper:p1'),
          current: true,
        },
      ],
    },
  }),
});
```

#### Login

A login endpoint is a password-guessing target and an argon2 CPU sink. Argon2 concurrency is bounded app-wide (one semaphore shared by every `hash` / `verify`), so an unthrottled `/login` can starve signup and password verification for everyone. Throttle it (`@nestjs/throttler`: per IP, plus per-account backoff or lockout), validate the body with bounds, and cap the request body size.

```ts
import { Body, Controller, Post, UnauthorizedException } from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { IsString, MaxLength, MinLength } from 'class-validator';
import { AuthenticationService, Public } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';

class LoginDto {
  @IsString() @MinLength(3) @MaxLength(254) email!: string;
  // MaxLength counts characters (UTF-16 code units), not bytes: the hasher's 1024 UTF-8 byte cap
  // (after NFKC) still applies, so verify returns false and hash rejects a longer password.
  @IsString() @MaxLength(1024) password!: string;
}

@Controller()
export class LoginController {
  constructor(
    private readonly passwords: PasswordService,
    private readonly auth: AuthenticationService,
    private readonly users: UsersRepository,
  ) {}

  @Public()
  @Throttle({ default: { limit: 5, ttl: 60_000 } }) // per IP; add per-account backoff / lockout in your store
  @Post('login')
  async login(@Body() body: LoginDto) {
    const user = await this.users.findByEmail(body.email);
    if (!user) {
      // Same argon2 cost as a real verify: the response time does not reveal unknown accounts.
      await this.passwords.verifyDummy(body.password);
      throw new UnauthorizedException();
    }
    const result = await this.passwords.verifyAndRehash(user.passwordHash, body.password);
    if (!result.ok) throw new UnauthorizedException();
    if (
      result.newHash &&
      // UPDATE users SET password_hash = $3 WHERE id = $1 AND password_hash = $2; true if it wrote
      !(await this.users.updatePasswordHash(user.id, user.passwordHash, result.newHash))
    ) {
      throw new UnauthorizedException(); // the password was changed during this login
    }
    return this.auth.issueSession(user.id, { amr: ['pwd'] });
  }
}
```

Store `newHash` only over the hash that was verified, as above. `UPDATE ... WHERE id = $1` alone has a race: hashing takes a while, and if the user changes the password meanwhile, the login writes back a hash of the **old** password, which then works again. A parallel login of the same user that upgraded the hash first gets the same 401; trying again works.

Wire it once at the app level:

```ts
// AppModule: ThrottlerModule.forRoot([{ ttl: 60_000, limit: 60 }]) and { provide: APP_GUARD, useClass: ThrottlerGuard }
// main.ts
const app = await NestFactory.create<NestExpressApplication>(AppModule); // keep the default bodyParser on
app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
// Before listen(): the default json / urlencoded parsers are skipped for the types set here.
app.useBodyParser('json', { limit: '10kb' });
app.useBodyParser('urlencoded', { limit: '10kb', extended: true });
```

Behind a proxy, key the throttler on the real client IP (`trust proxy` and a `ThrottlerGuard` subclass overriding `getTracker`). For per-account limits, track failures by account id in a shared store (Redis), not only per IP, so a botnet cannot rotate IPs against one account.

## Validation

At boot (in `register`, or when the `registerAsync` factory resolves) the module throws if:

- `issuer` or `audience` is missing or empty (otherwise the `iss`/`aud` checks would be silently skipped)
- both or neither of `keys` / `keyStore` (issuer) or `keys` / `jwksUrl` (client) are set
- a key is not a valid PEM or JWK, does not match its `alg`, uses an algorithm outside the allow-list (`Ed25519`, `ES256`, `ES384`, `PS256`, `RS256`, `ML-DSA-65`), is an RSA key shorter than 2048 bits (2048 to 3071 bits is accepted with a boot warning) or with a public exponent that is even or below 65537, or is a JWK whose own `use`, `key_ops` or `alg` says that it is for something else
- an ML-DSA-65 key on a Node without ML-DSA (`ML-DSA-65 requires Node >= 24.7.0`). An ML-DSA PEM without `alg` on such a Node fails as `privateKey is not a valid PEM or JWK key` (or `publicKey ...`) when its OpenSSL cannot parse ML-DSA, and with the gate message when it can (Node 22 builds with OpenSSL 3.5); set `alg: 'ML-DSA-65'` (or use an `AKP` JWK) to always get the gate message
- the issuer has no single `active` key with a `privateKey`, or two keys share a `kid`, or one key is configured under two kids
- `AuthenticationModule` or `AuthenticationClientModule` is registered more than once in the application
- `globalGuard` is not a boolean (`globalGuard must be a boolean`), `extractors` is not a non-empty array of functions (`extractors must be a non-empty array of functions`; a sparse array fails too), or `validateUser` is not a function (`validateUser must be a function`)
- (at `app.init()` / `listen()`, not a bare `compile()`) both modules install the global guard (`AuthenticationModule and AuthenticationClientModule both install the global guard; set globalGuard: false on one of them`)
- `privateKey` and `publicKey` of one entry do not match
- a resource server's `keys` include a `privateKey` (it only verifies)
- the PEM contains literal `\n` sequences (common with env vars) instead of real newlines
- `refreshTokenStore` or `revocationStore` does not expose the port methods
- an option is unknown (`unknown option "sessionMaxAgee"`), belongs to the other module (`jwksUrl is an AuthenticationClientModule option`) or is next to `useFactory` instead of returned by it (`globalGuard must be returned by useFactory, not set next to it`). It fails even when its value is `undefined`. An instance of a config class is not checked for unknown names, because it may have fields of its own (`EnvelopeModule` and `PasswordModule` do check it)
- an entry of `keys` has an unknown field (`unknown key field "statuss"`)
- `jwksRoute` is not a boolean (`jwksRoute must be a boolean`), or the `registerAsync` factory returns it (`jwksRoute must be set next to useFactory, not returned by it`)
- `onAuthEvent` is not a function (`onAuthEvent must be a function`)
- an `expiresIn` (including `sessionMaxAge` when set) is missing, not positive, or a digit-only string (`"900"` is ambiguous; use `900` or `"15m"`)
- `jwksUrl` is not `https` (`allowInsecureJwksUrl: true` allows `http` only, never `file:` or `data:`)
- `allowGenericTyp` or `allowInsecureJwksUrl` is set to anything but `true` / `false` (the string `"false"` fails boot instead of enabling the weaker rule)

Other throws happen elsewhere, not at module boot:

- `fromCookie(...)` and `new CsrfGuard(...)` throw when called if the options are not an object (`invalid cookie options`, `invalid CSRF options`), an option is unknown, or `allowedOrigins` is not a list of canonical origins.
- `@Public()` combined with `@Roles()`, `@Scopes()` or `@RequireAmr()` throws when the class loads (`@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth`).
- The same `@Roles()`, `@Scopes()` or `@RequireAmr()` twice on one method or one class throws when the class loads.
- A `validateUser` that returns a non-object truthy value (a number, a string, an array) throws at request time (`validateUser must return an object, true, or a falsy value`, a 500).

Error messages name the offending option and never include key material.

## API

| Export | Purpose |
|---|---|
| `AuthenticationModule.register(options)` / `.registerAsync(asyncOptions)` | Issuer module |
| `AuthenticationClientModule.register(options)` / `.registerAsync(asyncOptions)` | Resource-server module |
| `AuthenticationService` | `issueSession`, `issueAccessToken`, `refreshSession`, `revokeSession`, `revokeAllSessions`, `revokeAccessToken` |
| `MemoryRefreshTokenStore`, `RefreshTokenStore`, `MemoryTokenRevocationStore`, `TokenRevocationStore`, `Session`, `IssueSessionOptions`, `IssuedAccessToken`, `IssueAccessTokenOptions`, `ClientCheckOptions` | Session stores and types |
| `AuthEvent`, `AuthEventListener` | Types of `onAuthEvent` (see [Audit events](#audit-events)) |
| `StaticKeyStore`, `MemoryKeyStore`, `KeyStore`, `KeyInput`, `ManagedKey`, `PublicJwk`, `importKey`, `signJwt`, `SignOptions`, `KeyError`, `TokenError`, `SIGNING_ALGORITHMS`, `toPublicJwks` | Re-exported from `@mik3dev/auth-crypto` |
| `JwtAuthGuard` | Per-route guard for issuer tokens. Ignores `@Public()` |
| `JwtClientAuthGuard` | Per-route guard for resource-server tokens. Ignores `@Public()` |
| `@Public()` | Opts a route or controller out of the global guard |
| `isPublic(reflector, context)` | Whether a route is open, for a global guard of your own (see [A global guard of your own](#a-global-guard-of-your-own)) |
| `@UseClientAuth()`, `@UseIssuerAuth()` | Authenticate a route with the named module's guard; the other module's global guard skips it (see [Issuer and resource server in one app](#issuer-and-resource-server-in-one-app)) |
| `@Roles(...)`, `@Scopes(...)`, `@RequireAmr(...)` | Authorization (see [Authorization decorators](#authorization-decorators)) |
| `@CurrentUser(property?)` | The stored user, or one of its properties; `undefined` without a guard. HTTP, GraphQL, socket.io |
| `fromBearerHeader`, `fromCookie(name, options?)`, `fromSocketIoHandshake`, `TokenExtractor`, `CookieExtractorOptions` | Token sources |
| `CsrfGuard`, `CsrfGuardOptions` | CSRF origin check for routes with a cookie of your own (see [CSRF check for your own forms](#csrf-check-for-your-own-forms)) |
| `JwksController` | `GET /.well-known/jwks.json`, `Cache-Control: public, max-age=300`; off with `jwksRoute: false` (see [JWKS route](#jwks-route)) |
| `EnvelopeModule`, `ENVELOPE`, `@InjectEnvelope()` (`@mik3dev/nestjs-auth/envelope`) | Envelope encryption as a global provider (see [`EnvelopeModule`](#envelopemodule)) |
| `PasswordModule`, `PasswordService`, `PasswordQueueFullError` (`@mik3dev/nestjs-auth/password`) | Password hashing, policy, HIBP and generators (see [`PasswordModule`](#passwordmodule)) |

### `AuthModuleOptions`

| Option | Type | Notes |
|---|---|---|
| `keys` | `KeyInput[]?` | Static keys; one `active` per algorithm, with a `privateKey`; the first one signs access tokens. Exactly one of `keys` / `keyStore` |
| `keyStore` | `KeyStore?` | For example `MemoryKeyStore` |
| `issuer` | `string` | `iss` claim |
| `audience` | `string` | `aud` claim; use one per service. `issueSession` can set another one per session |
| `accessTokenExpiresIn` | `string \| number` | e.g. `'15m'` or seconds |
| `refreshTokenExpiresIn` | `string \| number` | Sliding lifetime of each refresh token, e.g. `'7d'` |
| `sessionMaxAge` | `string \| number?` | Absolute cap on a session across rotations. Default none |
| `refreshTokenStore` | `RefreshTokenStore?` | Default: in-memory (warns at boot) |
| `revocationStore` | `TokenRevocationStore?` | Enables `revokeAccessToken` and the `jti` check |
| `onAuthEvent` | `(event: AuthEvent) => void \| Promise<void>` | Optional listener for session events; not awaited (see [Audit events](#audit-events)) |
| `jwksRoute` | `boolean?` | Default `true`. `false` removes `GET /.well-known/jwks.json`. With `registerAsync`, set it next to `useFactory` |
| `clockToleranceSec` | `number?` | Allowed skew for `exp` / `nbf`. Default 0, max 300 |
| `globalGuard` | `boolean?` | Default `true`. `false` makes the module's global guard a no-op |
| `extractors` | `TokenExtractor[]?` | Replaces the default token sources in every context |
| `validateUser` | `(payload, context) => object \| boolean \| null \| undefined` (or a Promise of it) | Maps the payload (a frozen copy) to `request.user`; falsy is 401 |

### `AuthClientModuleOptions`

| Option | Type | Notes |
|---|---|---|
| `keys` | `KeyInput[]?` | The issuer's public keys (with `kid` for third-party providers). Exactly one of `keys` / `jwksUrl` |
| `jwksUrl` | `string?` | https JWKS URL |
| `allowInsecureJwksUrl` | `boolean?` | Allow `http` JWKS; local development only. Must be a boolean |
| `algorithms` | `SigningAlgorithm[]?` | Accepted algorithms. Default: the whole allow-list |
| `allowGenericTyp` | `boolean?` | Accept `typ` `at+jwt` / `JWT` / missing and optional `iat` / `jti` (third-party issuers). Must be a boolean |
| `revocationStore` | `TokenRevocationStore?` | `jti` denylist; must see the issuer's revocations |
| `issuer` | `string` | Expected `iss` |
| `audience` | `string` | Expected `aud` |
| `clockToleranceSec` | `number?` | Allowed skew for `exp` / `nbf`. Default 0, max 300 |
| `globalGuard` | `boolean?` | Default `true`. `false` makes the module's global guard a no-op |
| `extractors` | `TokenExtractor[]?` | Replaces the default token sources in every context |
| `validateUser` | `(payload, context) => object \| boolean \| null \| undefined` (or a Promise of it) | Maps the payload (a frozen copy) to `request.user`; falsy is 401 |

## Versioning

What a minor version can and cannot change is in [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning). In short: exported names, options, defaults and types are stable from `1.0.0` on; error and log texts are not.

## Known limitations (planned)

- `MemoryRefreshTokenStore` and `MemoryTokenRevocationStore` are single-process; use shared stores when running several instances.
- Access tokens are valid until `exp` unless you use `revocationStore` + `revokeAccessToken`.
- `MemoryKeyStore` is not shared across instances and does not survive restarts. It has no emergency revoke: to drop a compromised key, restart (which invalidates every token) or use `StaticKeyStore` and remove the key.
- The modules are always global; there is no `isGlobal: false` option.
- RPC / microservice token extraction and the raw `ws` adapter are not supported; GraphQL subscriptions are denied, not supported.
- Register each module once per application. Validating tokens from several issuers with several `AuthenticationClientModule` registrations is not supported yet (planned).

## License

MIT
