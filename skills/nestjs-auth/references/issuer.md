# Issuer

Covers `AuthenticationModule`, issuing, refreshing and revoking sessions, the refresh and revocation store contracts, and the JWKS endpoint.

The issuer is the app that logs users in. It signs access tokens, hands out opaque refresh tokens and
publishes its public keys at `GET /.well-known/jwks.json`. A service that only checks tokens is a
resource server: see resource-server.md.

Full app: https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/auth-server

## 1. Register the module

Register `AuthenticationModule` once, in the root module. It is global: `AuthenticationService`,
`JwtAuthGuard` and the global guard work in every feature module without importing it again.

```ts
import { generateKeyPairSync } from 'node:crypto';
import { Module } from '@nestjs/common';
import { AuthenticationModule } from '@mik3dev/nestjs-auth';

// Dev only: a fresh Ed25519 key per boot, so every token dies on restart. In production read the
// PEM from a secret manager, or seal it (see envelope.md), and keep a stable key with rotation.
const { privateKey } = generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

@Module({
  imports: [
    AuthenticationModule.register({
      keys: [{ privateKey }],
      issuer: 'https://auth.example.com',
      audience: 'example-api',
      accessTokenExpiresIn: '15m',
      refreshTokenExpiresIn: '7d',
      sessionMaxAge: '30d',
    }),
  ],
})
export class AppModule {}
```

With configuration from DI, use `registerAsync({ imports?, inject?, useFactory })`. The factory runs
once at boot; its result is validated like `register()` input.

```ts
import { Module } from '@nestjs/common';
import { AuthenticationModule, type RefreshTokenStore, type TokenRevocationStore } from '@mik3dev/nestjs-auth';

/** Your shared implementations, for example backed by Redis or SQL (section 4). */
declare const sharedRefreshTokenStore: RefreshTokenStore;
declare const sharedRevocationStore: TokenRevocationStore;

export const REFRESH_TOKEN_STORE = Symbol('REFRESH_TOKEN_STORE');
export const REVOCATION_STORE = Symbol('REVOCATION_STORE');

// The factory's tokens must be visible to it: import the module that exports them (or make it @Global()).
@Module({
  providers: [
    { provide: REFRESH_TOKEN_STORE, useValue: sharedRefreshTokenStore },
    { provide: REVOCATION_STORE, useValue: sharedRevocationStore },
  ],
  exports: [REFRESH_TOKEN_STORE, REVOCATION_STORE],
})
export class StoresModule {}

function requireEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`missing env ${name}`);
  return value;
}

export const auth = AuthenticationModule.registerAsync({
  imports: [StoresModule],
  inject: [REFRESH_TOKEN_STORE, REVOCATION_STORE],
  useFactory: (refreshTokenStore: RefreshTokenStore, revocationStore: TokenRevocationStore) => ({
    keys: [{ privateKey: requireEnv('JWT_PRIVATE_KEY') }],
    issuer: requireEnv('JWT_ISSUER'),
    audience: requireEnv('JWT_AUDIENCE'),
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
    sessionMaxAge: '30d',
    refreshTokenStore,
    revocationStore,
  }),
});
```

### Options (`AuthModuleOptions`)

| Option | Required | Default | Notes |
|---|---|---|---|
| `keys` | one of `keys` / `keyStore` | | `KeyInput[]`; at least one `active` key with a `privateKey`, at most one per algorithm (keys-and-rotation.md) |
| `keyStore` | one of `keys` / `keyStore` | | A `KeyStore` such as `MemoryKeyStore` or your KMS adapter |
| `issuer` | yes | | `iss` claim; non-empty string |
| `audience` | yes | | `aud` claim; every resource server must expect this exact value |
| `accessTokenExpiresIn` | yes | | Whole seconds (`900`) or a timespan (`'15m'`). A digit-only string (`'900'`) fails boot |
| `refreshTokenExpiresIn` | yes | | Sliding lifetime of each refresh token |
| `sessionMaxAge` | no | no cap | Absolute cap on a session across refreshes; also caps access-token `exp` |
| `refreshTokenStore` | no | `MemoryRefreshTokenStore` (boot warning) | See section 4 |
| `revocationStore` | no | none | Enables `revokeAccessToken` and the `jti` check |
| `onAuthEvent` | no | none | Listener for session events: audit, alerts (section 2, Audit events) |
| `jwksRoute` | no | `true` | `false` removes the JWKS route (section 5). With `registerAsync`, set it next to `useFactory`, never in its result |
| `clockToleranceSec` | no | `0` | Max `300` |
| `globalGuard` | no | `true` | `false` makes the global guard a no-op (routes-and-guards.md) |
| `extractors` | no | Bearer (http), handshake (socket.io) | Replaces the defaults everywhere |
| `validateUser` | no | none | Maps the verified payload to `request.user` |

- `allowGenericTyp` is a client-only option: setting it here, even to `undefined`, fails boot.
- Every shape error throws at boot as `[AuthenticationModule] Invalid options: <message>`
  (troubleshooting.md).
- Set `sessionMaxAge`. Without it a refresh token used once per `refreshTokenExpiresIn` slides forever
  and carries the login-time roles forever.

## 2. Sessions

| Method | Does | Fails with |
|---|---|---|
| `issueSession(subject, { amr, authTimeSec?, scope?, roles?, clientId?, audience?, loginId?, claims? })` | Starts a session (one refresh family); returns `Session` | plain `Error` on bad input (a 500: a bug, not a 401) |
| `issueAccessToken(subject, options?)` | One access token, no session: nothing stored, no event. Options of `issueSession`, all optional | plain `Error` on bad input |
| `refreshSession(refreshToken, { clientId }?)` | Consumes the token, returns a new `Session` in the same family | `401 Unauthorized` for every token failure, another client included |
| `revokeSession(refreshToken, { clientId }?)` | Logout: revokes the token's family | never for a bad token or another client (silent no-op) |
| `revokeAllSessions(subject)` | Revokes every session of the subject existing now | `Error('invalid session subject')` |
| `revokeAccessToken(payload)` | Denies one access token by `jti` until `exp` + 300 s | `Error('revocationStore is not configured')`, `Error('payload must have jti and exp')` |

`Session` = `{ accessToken, tokenType: 'Bearer', expiresIn, jti, exp, scope?, sessionId, refreshToken,
refreshExpiresIn }` (lifetimes in seconds, `exp` in epoch seconds). `jti` and `exp` are what
`revokeAccessToken` takes: do not decode your own token. `issueAccessToken` returns the first six.

`issueSession` rules:

- `amr` is required and non-empty (RFC 8176, for example `['pwd']`, `['pwd', 'otp']`).
- `scope` is a string or a list of strings without whitespace (joined with spaces). `roles` is a
  string array.
- `claims` must be JSON values (no `Date`, class instance, `undefined`, `NaN`), depth <= 32, at most
  4 KiB as UTF-8 JSON, else `Error('invalid claims')`.
- These names are reserved and throw in `claims`: `iss`, `aud`, `sub`, `exp`, `iat`, `nbf`, `jti`, `amr`,
  `auth_time`, `scope`, `roles`, `token_use`, `sid`, `client_id`, `cnf`. The service sets them itself
  (never `nbf`, `token_use` or `cnf`). Do not spread a user object into `claims`.
- Call it only after your own credential check. The library never sees passwords (passwords.md).

```ts
import { Body, Controller, Get, HttpCode, Post, UnauthorizedException } from '@nestjs/common';
import { AuthenticationService, CurrentUser, Public, type JwtPayload, type Session } from '@mik3dev/nestjs-auth';

/** Your credential check (see passwords.md); undefined when the credentials are wrong. */
declare function verifyCredentials(email: string, password: string): Promise<{ id: string; roles: string[] } | undefined>;

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthenticationService) {}

  @Public()
  @HttpCode(200)
  @Post('login')
  async login(@Body('email') email: string, @Body('password') password: string): Promise<Session> {
    const user = await verifyCredentials(email, password);
    if (!user) throw new UnauthorizedException();
    return this.auth.issueSession(user.id, { amr: ['pwd'], roles: user.roles });
  }

  @Public() // the refresh token is the credential here; rate-limit this route
  @HttpCode(200)
  @Post('refresh')
  refresh(@Body('refresh_token') refreshToken: string): Promise<Session> {
    return this.auth.refreshSession(refreshToken);
  }

  @HttpCode(204) // behind the global guard: needs the access token
  @Post('logout')
  async logout(@Body('refresh_token') refreshToken: string, @CurrentUser() user: JwtPayload): Promise<void> {
    await this.auth.revokeSession(refreshToken);
    // The verified payload (needs jti + exp): a mapping validateUser must keep them, e.g. { ...payload, ... }.
    await this.auth.revokeAccessToken(user); // only with revocationStore configured
  }

  @HttpCode(204)
  @Post('logout-all')
  async logoutAll(@CurrentUser() user: JwtPayload): Promise<void> {
    await this.auth.revokeAllSessions(user.sub);
    await this.auth.revokeAccessToken(user);
  }

  @Get('me')
  me(@CurrentUser() user: JwtPayload): JwtPayload {
    return user;
  }
}
```

### Several clients and APIs

For an issuer that serves more than one app or API (for example an OAuth 2.1 server). An app with one
front end and one API needs none of this.

```ts
import { Injectable } from '@nestjs/common';
import { AuthenticationService } from '@mik3dev/nestjs-auth';

@Injectable()
export class TokenService {
  constructor(private readonly auth: AuthenticationService) {}

  // The user is logged in; the client and the audience were checked against your own lists.
  login(userId: string, clientId: string, audience: string, loginId: string) {
    return this.auth.issueSession(userId, { amr: ['pwd'], clientId, audience, loginId });
  }

  // clientId as it came in the request, or the client your app authenticated.
  refresh(refreshToken: unknown, clientId: unknown) {
    return this.auth.refreshSession(refreshToken, { clientId });
  }

  // client_credentials: no user, no refresh token.
  machine(clientId: string) {
    return this.auth.issueAccessToken(clientId, { clientId, scope: 'reports:read' });
  }
}
```

- `clientId` is claim `client_id`, `audience` is `aud` (default: the module's), `loginId` is `sid`. Each is a
  non-empty string, stored with the session and repeated on every refresh.
- A session with a `clientId` needs the same one on every refresh; a session without one needs none.
  A mismatch is a 401 that does not use the token up. It is a comparison, not authentication: check the
  client's secret or key first when it has one.
- `audience`: the issuer's own guard accepts only the module's `audience`. A client that names an
  audience must be checked against your list.
- `loginId` is one login shared by several apps (single sign-on); `sessionId` is one app's session.
- `issueAccessToken` with a client id as subject: that id must never equal a user id.
- To end the sessions of a login or a client, add a method to your own store that marks their families as
  revoked, in the same transaction as the change that causes it. Save `session.clientId` / `session.loginId`
  in columns and keep them on used tokens. `onAuthEvent` does not see it.

### Refresh rules

- Refresh tokens are opaque: 32 random bytes in base64url (43 chars). Not JWTs; there is no refresh
  guard. The store only ever sees their SHA-256 hex.
- Single use and sliding: each `refreshSession` burns the token and returns a successor that lives
  `refreshTokenExpiresIn`, capped by `sessionMaxAge`. A refresh with less than 1 s left to the session
  deadline is 401, and the token is not used up.
- Reuse detection is strict: presenting an already-used token, however old, revokes the whole family and logs warn
  `Refresh token reuse detected`. Two concurrent refreshes with one token therefore log the user out.
  Make clients serialize refreshes (one in flight, others wait for its result).
- Every token failure (malformed, unknown, expired, reused, revoked, past `sessionMaxAge`, another client)
  is the same 401. Store and key-store errors propagate unchanged (not 401).
- The signing key is fetched and the new refresh token is saved before the old one is consumed, so a
  store that fails before that does not burn it: retry with the same token. An answer lost after the
  consume (a dropped connection) does burn it: the retry is a replay and the user must log in again.
- Rate-limit `/auth/refresh` and `/auth/login` yourself (for example `@nestjs/throttler`); the library
  does not.

### Session data is frozen at login

`amr`, `auth_time`, `scope`, `roles`, `clientId`, `audience`, `loginId` and `claims` are stored with the
family and copied into every refreshed access token. After a role, permission, password or ban change:

1. Call `revokeAllSessions(subject)`: no refresh succeeds after that; the user logs in again.
2. Access tokens already issued stay valid until `exp`. To cut them off, call
   `revokeAccessToken(payload)` for each one you know of (needs `revocationStore`), or check the user
   in `validateUser` on every request (routes-and-guards.md), or keep `accessTokenExpiresIn` short.

`revokeAllSessions` covers sessions that exist at call time; a later login is unaffected.

### Audit events

`onAuthEvent` is the only way to tell a reused refresh token from any other 401, and to link a login to
its refreshes (`sessionId`, stable from login to logout).

```ts
import { AuthenticationModule, type AuthEvent, type AuthModuleOptions } from '@mik3dev/nestjs-auth';

declare const options: AuthModuleOptions;
/** Your audit log. */
declare function record(entry: { type: string; sessionId?: string; subject?: string }): Promise<void>;
declare function alertPossibleTheft(sessionId: string, subject?: string): Promise<void>;

export const authModule = AuthenticationModule.register({
  ...options,
  onAuthEvent: async (event: AuthEvent) => {
    switch (event.type) {
      case 'refresh.reused':
        return alertPossibleTheft(event.sessionId, event.subject);
      default: // new types may appear in a minor version
        return record(event);
    }
  },
});
```

- Types: `session.issued` (`sessionId`, `subject`, `amr`), `session.refreshed` (`sessionId`, `subject`),
  `session.revoked` (`sessionId`, `subject?`), `session.all_revoked` (`subject`), `refresh.reused`
  (`sessionId`, `subject?`; only from `refreshSession`, which then revokes the session with no extra
  `session.revoked`; a logout with a used token is a `session.revoked`),
  `access_token.revoked` (`jti`, `subject?`). All have `at` (epoch ms). No tokens, hashes or claims.
- Not awaited and cannot fail the call: a throw or rejection is dropped and logged as warn
  `Auth event listener failed` (at most once per 30 s). Delivery is best effort: a trail that must not
  lose entries belongs in the app's own transaction.
- Called without a `this`: pass `event => audit.record(event)`, not `audit.record`.
- Concurrent requests can repeat an event or deliver a `session.refreshed` late: once a `sessionId` was
  revoked or reused, treat it as ended.
- For the IP or user agent, read an `AsyncLocalStorage` (or `nestjs-cls`) in the listener: it runs in the
  async context of the request.
- Failed logins and guard 401 / 403 are not reported: record failed logins in your login route.

## 3. Logout window and access-token revocation

`revokeSession` / `revokeAllSessions` end refresh tokens only. An access token stays valid until its
`exp` unless:

1. `revocationStore` is set on the issuer **and the same store (or one that sees the issuer's writes)
   is set on every resource server** (`AuthenticationClientModule` option of the same name), and
2. you call `revokeAccessToken(payload)` with the verified payload (`request.user` /
   `@CurrentUser()`). It needs a non-empty `jti` and a finite `exp`, and denies the `jti` until
   `exp` + 300 s (the maximum `clockToleranceSec`). With a `validateUser` that returns its own object,
   that object becomes `request.user`: return `{ ...payload, ... }` so `jti` and `exp` survive.

Every guard then checks the store by `jti` after the token's claims. If the store throws or answers anything but a boolean, the request
is 503 and warn `Revocation check failed` is logged (at most once per 30 s per verifier).
`revokeAccessToken` does not touch refresh tokens: call `revokeSession` too.

## 4. Stores

Both are ports. Pass your own implementation (Redis, SQL); Postgres versions are in the example app:
https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/auth-server/src/storage/pg
Run its contract tests (`../store.contract.ts`) against yours.

`RefreshTokenStore` (all times epoch ms):

| Method | Contract |
|---|---|
| `save(record)` | Store `{ tokenHash, familyId, expiresAt, familyExpiresAt?, session }` (`familyId` is the `sessionId` of `onAuthEvent`). A record saved into an already revoked family must consume as `invalid`. One record per token, not per session: a refresh saves the new token before it consumes the old one, so never touch the family's other tokens, here or in `consume` |
| `find(tokenHash, now)` | What `consume` would answer, changing nothing, not even the time of last use (for a used token whose whole family has expired, the two may differ: `reused` or `invalid`). Return the record with its `familyExpiresAt`; leave it out when there is none, never `null`. Read the primary, not a replica, and include used tokens: the client of a token that `find` misses is compared only after `consume` has used it up |
| `consume(tokenHash, now)` | **Atomic per `tokenHash`**: of any number of concurrent calls for one hash, exactly one returns `{ status: 'ok', record }`, the others `{ status: 'reused', familyId, subject?, clientId }` (`subject` only feeds `onAuthEvent`; `clientId` is `session.clientId`, `undefined` without one). A used token stays `reused` while any token of its family has not expired, whatever its own expiry. Unknown or revoked-family tokens, and those that expired (`now >= expiresAt`) without being used, return `{ status: 'invalid' }` |
| `revokeFamily(familyId)` | Revoke every token of the family, consumed ones included, and any saved into it later |
| `revokeSubject(subject)` | Revoke the families of `subject` that exist at call time, not later logins |

- Implement `consume` as one atomic operation: a single conditional `UPDATE ... WHERE consumed_at IS
  NULL ... RETURNING` in SQL, or a Lua script / `WATCH`-`MULTI` in Redis. A read-then-write is a race
  that lets a stolen token be refreshed twice.
- Store `session` whole, as one JSON value: later minor versions may add fields. Losing `session.audience`
  gives no error and turns a token for another API into one for the module's `audience`.
- Keep a consumed token as a marker (family, subject, client, expiry) until **every** token of its family has
  expired, not only until its own expiry: a thief may hold a later one, and the replay is the only sign of it.
  Prune a family only as a whole (statement in the example's `schema.sql`), and do not
  let a key expire with its own token (Redis TTL): the contract tests see neither. That is one small row
  per refresh, so set `sessionMaxAge` to bound it.

`TokenRevocationStore`: `revoke(jti, expiresAt)` (finite epoch ms; the entry may be forgotten after it)
and `isRevoked(jti, now)` (true while revoked and `now < expiresAt`).

Shared stores: more than one issuer instance needs one shared `RefreshTokenStore` (atomic `consume`);
more than one verifier (issuer instances, resource servers, replicas) needs one shared
`TokenRevocationStore` that all read and the issuer writes. `MemoryRefreshTokenStore` and `MemoryTokenRevocationStore` are per process and lost on restart. The
issuer logs a boot warning when `refreshTokenStore` is defaulted. There is no default revocation store.

## 5. JWKS endpoint

- `GET /.well-known/jwks.json` is registered by the module (controller `JwksController`), is
  `@Public()` and answers `Cache-Control: public, max-age=300` (`no-store` when it fails, also when the store returns no keys).
- It publishes the `next`, `active` and `retiring` public keys, recomputed on each request, so a
  rotation shows at once. A key-store error is logged as `Error generating JWKS: ...` and answered 500.
- `app.setGlobalPrefix()` applies to it like any controller: point the resource servers' `jwksUrl` at
  the prefixed path or exclude the route from the prefix. API versioning does not move the route.
- If your app serves `/.well-known/jwks.json` itself, in any version, set `jwksRoute: false`. If an
  interceptor sets its own `Cache-Control` for this route, set it after `next.handle()`.
- `jwksRoute: false` removes the route (a CDN or gateway serves the JWKS, or the app owns the path).
  Resource servers with a `jwksUrl` still need the keys: serve them from a `@Public()` controller with
  `toPublicJwks(await keyStore.getVerificationKeys())` (exported by `@mik3dev/nestjs-auth`), read on
  every request, with a cache of 5 minutes or less (set the header after reading the keys: `@Header`
  would also mark a 500 as cacheable). With static `keys`, provide
  `StaticKeyStore.create(keys)` yourself, pass it as `keyStore` instead of `keys` and inject it there:
  the module's own store is not exported.
- Rotation and key choice: keys-and-rotation.md.

## 6. Checklist

- [ ] One `AuthenticationModule` registration, in the root module.
- [ ] Login, refresh, signup and health routes are `@Public()`; everything else stays guarded.
- [ ] `sessionMaxAge` set; `accessTokenExpiresIn` short (minutes).
- [ ] Shared `refreshTokenStore` with atomic `consume` once there is more than one issuer instance.
- [ ] Same `revocationStore` on the issuer and every resource server, if you revoke access tokens.
- [ ] `revokeAllSessions` after role / password changes.
- [ ] Login and refresh are rate-limited; clients serialize refreshes.
- [ ] Unknown user at login: `verifyDummy` before the 401 (passwords.md).
