# Routes and guards

Covers the global guard, `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`, markers, `@CurrentUser`, `validateUser`, extractors, cookies with CSRF, and HTTP / GraphQL / socket.io on Nest 11 and 12.

## 1. The global guard

Both `AuthenticationModule` (issuer) and `AuthenticationClientModule` (resource server) install a
global guard, on by default. Every HTTP and GraphQL route (and, on Nest 12, every socket.io message
handler) needs a valid access token unless it is `@Public()`.

Pipeline, in order (the same for the global and the per-route guards):

1. Marker: the global guard skips a route marked for the other module (`@UseClientAuth()` /
   `@UseIssuerAuth()`, section 5).
2. `@Public()`: the global guard skips the route, unless the route also has `@Roles`, `@Scopes`,
   `@RequireAmr` or a marker (then it is always authenticated). Per-route guards ignore `@Public()`.
3. Context: http, graphql (`req` of the GraphQL context) or socket.io handshake. Anything else
   (rpc, raw `ws`) is 401.
4. Verify: the first extractor that returns a string supplies the token; signature, `typ`, claims,
   revocation.
5. CSRF: only when the token came from a `fromCookie` extractor passed directly (section 6).
6. `validateUser`, if configured (section 4).
7. Authorization decorators, read from the verified payload (section 3).
8. Store the user: `request.user` (http) or `req.user` (GraphQL); per message on socket.io, per operation on `graphql-ws`.

Failures: `401 Unauthorized` (no token, bad token, `validateUser` said no) or `403 Forbidden`
(authenticated but roles / scopes / `amr` / CSRF fail). The response never says which check failed;
keep it that way. `503 Service Unavailable` means that the keys or the `revocationStore` could not be
read, so the token was not checked: still refused, but the client should retry and keep its token.

Over HTTP the guards' 401 carries `WWW-Authenticate`: `Bearer realm="api"` without a token,
`Bearer realm="api", error="invalid_token"` with one that was refused. Do not add an exception filter
for it. A header already set on the response (for example by `validateUser`, for step-up) is kept.

## 2. Which guard

| App | Global guard comes from | Per-route guard |
|---|---|---|
| Issuer only | `AuthenticationModule` | `JwtAuthGuard` |
| Resource server only | `AuthenticationClientModule` | `JwtClientAuthGuard` (`JwtAuthGuard` fails DI here) |
| Both modules | the one with `globalGuard` on | the other one, via `@UseClientAuth()` / `@UseIssuerAuth()` |

- Use a per-route guard only where the global guard does not run: `globalGuard: false`, Nest 11
  gateways (section 8), or routes marked for the other module (the marker adds the guard for you).
- Never stack `@UseGuards(JwtAuthGuard)` on a route the same module's global guard covers: the
  pipeline runs twice (two verifications, two revocation checks, two `validateUser` calls).
- Per-route guards ignore `@Public()`: put public handlers where no per-route guard applies.
- `globalGuard: false` leaves every unguarded route open, and `@Roles` / `@Scopes` / `@RequireAmr`
  protect nothing on a route no guard runs on. Do not turn it off to fix a 401: mark the route
  `@Public()` or send a token.
- An app that authenticates its routes in another way (browser sessions) sets `globalGuard: false` on
  every module it registers and adds its own `APP_GUARD`. `isPublic(reflector, context)` gives it the same answer as the
  library's global guard, the JWKS route included: `false` where `@Roles`, `@Scopes`, `@RequireAmr` or a
  marker applies. It does not enforce those decorators.
- That guard runs before the library's per-route guards, so it must skip routes that take an access
  token, or they get 401 with a valid one. Set the mark and the guard in one decorator (`BearerAuth`
  below), never the mark alone: that leaves the route open.
- In a resource server, `BearerAuth` uses `JwtClientAuthGuard` (`JwtAuthGuard` fails DI there). Marker
  routes need the mark too: `applyDecorators(SetMetadata(BEARER, true), UseClientAuth())`. Never put two
  of these on one route: both guards run.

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

## 3. Decorators

```ts
import { Controller, Delete, Get, Post } from '@nestjs/common';
import { CurrentUser, Public, RequireAmr, Roles, Scopes, type JwtPayload } from '@mik3dev/nestjs-auth';

@Roles('admin', 'support') // class level: any of these roles, for every method below
@Controller('accounts')
export class AccountsController {
  @Get()
  list(@CurrentUser() user: JwtPayload): { sub: string } {
    return { sub: user.sub };
  }

  @Roles('admin') // method level overrides the class `@Roles` (no merge)
  @RequireAmr('otp', 'hwk') // AND: also needs one of these authentication methods
  @Delete(':id')
  remove(): void {}

  @Scopes('accounts:write', 'accounts:audit') // all of these scopes
  @Post('audit')
  audit(): void {}
}

@Public() // whole controller is open
@Controller('health')
export class HealthController {
  @Get()
  check(): { ok: true } {
    return { ok: true };
  }
}
```

| Decorator | Claim | Passes when |
|---|---|---|
| `@Roles(...)` | `roles` (string array) | the token has any listed role |
| `@Scopes(...)` | `scope` (space-separated string) | the token has all listed scopes |
| `@RequireAmr(...)` | `amr` (string array) | the token has any listed method |

- Different decorators on one route combine with AND. Method level overrides class level of the same
  kind. A missing or malformed claim fails (403). A decorator without values throws at class load.
- The same decorator twice on one method or class throws at class load: put every value in one.
- They read the verified token, never the object `validateUser` returns: `validateUser` cannot widen
  access. Claims are frozen at login (issuer.md).
- `@Public()` with `@Roles`, `@Scopes`, `@RequireAmr`, `@UseClientAuth()` or `@UseIssuerAuth()`
  (method, class, or inherited from a base class, either order) throws at class load:
  `@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth`.
- On a getter, setter, property or parameter they throw `<decorator> can only decorate methods or
  classes`.
- A decorator that replaces the method with a wrapper, placed above the auth decorators, drops their
  metadata (Nest reads it from the final function). Put wrapping decorators below the auth ones.
- `@CurrentUser()` returns the stored user (or `undefined` where no guard ran);
  `@CurrentUser('sub')` returns one own property. Type the parameter yourself; import `JwtPayload`
  with `import type` / `type` (decorator metadata, TS1272).

## 4. `validateUser`

Runs after verification and CSRF, before the authorization decorators. It receives a frozen deep copy
of the payload and the `ExecutionContext`. Return an object (becomes `request.user`), `true` (keep the
payload), or `null`, `undefined` or `false` (401). Any other value (`0`, `''`, a number, string or
array) throws `validateUser must return an object, true, or a falsy value` (a 500); a thrown
`HttpException` keeps its status. A returned object replaces the payload as `request.user`: spread the
payload (`{ ...payload, ... }`) to keep `jti` / `exp` for `revokeAccessToken`.

```ts
import { Module } from '@nestjs/common';
import { AuthenticationClientModule, type JwtPayload } from '@mik3dev/nestjs-auth';

export const USERS = Symbol('USERS');

export interface UsersLookup {
  findById(id: string): Promise<{ id: string; banned: boolean; name: string } | undefined>;
}

/** Your implementation (database, cache). */
declare const usersLookup: UsersLookup;

@Module({ providers: [{ provide: USERS, useValue: usersLookup }], exports: [USERS] })
export class UsersModule {}

export const authClient = AuthenticationClientModule.registerAsync({
  imports: [UsersModule],
  inject: [USERS],
  useFactory: (users: UsersLookup) => ({
    jwksUrl: process.env.JWKS_URL ?? '',
    issuer: process.env.JWT_ISSUER ?? '',
    audience: process.env.JWT_AUDIENCE ?? '',
    // A database hit on every request: cache it if that is too slow.
    validateUser: async (payload: JwtPayload) => {
      const user = await users.findById(payload.sub);
      if (!user || user.banned) return false; // 401
      return { ...payload, name: user.name }; // request.user
    },
  }),
});
```

Use it to cut off banned or deleted users before their access token expires. Roles changed in the
database still need `revokeAllSessions` (issuer.md), because the decorators read the token.

## 5. Issuer and resource server in one app

Both global guards on fails at `app.init()` / `listen()`: `AuthenticationModule and
AuthenticationClientModule both install the global guard; set globalGuard: false on one of them`.

```ts
import { Controller, Get, Module } from '@nestjs/common';
import { AuthenticationClientModule, AuthenticationModule, CurrentUser, Roles, UseClientAuth } from '@mik3dev/nestjs-auth';

@Controller('partner')
export class PartnerController {
  @UseClientAuth() // token checked by the client module; the issuer's global guard skips this route
  @Roles('partner')
  @Get('orders')
  orders(@CurrentUser('sub') partner: string): { partner: string } {
    return { partner };
  }
}

@Module({
  imports: [
    AuthenticationModule.register({
      keys: [{ privateKey: process.env.JWT_PRIVATE_KEY ?? '' }],
      issuer: 'https://auth.example.com',
      audience: 'example-api',
      accessTokenExpiresIn: '15m',
      refreshTokenExpiresIn: '7d',
    }), // global guard on: issuer tokens everywhere else
    AuthenticationClientModule.register({
      jwksUrl: 'https://partner-idp.example.com/.well-known/jwks.json',
      issuer: 'https://partner-idp.example.com',
      audience: 'example-api',
      globalGuard: false,
    }),
  ],
  controllers: [PartnerController],
})
export class AppModule {}
```

- `@UseClientAuth()` = marker + `@UseGuards(JwtClientAuthGuard)`; `@UseIssuerAuth()` is the reverse.
  They work on a method or a controller and combine with `@Roles` / `@Scopes` / `@RequireAmr`.
- Do not mark a route for the module whose global guard is on (`@UseIssuerAuth()` under the issuer's
  global guard): the pipeline runs twice.
- Both markers on one route (method vs class, or a base class) throw
  `@UseClientAuth() and @UseIssuerAuth() cannot be combined`.

## 6. Token sources, cookies and CSRF

Defaults: http and GraphQL read `Authorization: Bearer <jwt>` (`fromBearerHeader`); socket.io reads
`handshake.auth.token`, else the handshake's Bearer header (`fromSocketIoHandshake`). `extractors`
**replaces both defaults**: list every source you need, the first match wins.

```ts
import { AuthenticationModule, fromBearerHeader, fromCookie, fromSocketIoHandshake } from '@mik3dev/nestjs-auth';

export const auth = AuthenticationModule.register({
  keys: [{ privateKey: process.env.JWT_PRIVATE_KEY ?? '' }],
  issuer: 'https://auth.example.com',
  audience: 'example-api',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
  extractors: [
    fromBearerHeader,
    // Pass fromCookie(...) directly: a wrapped one is not recognised and skips CSRF.
    fromCookie('__Host-access_token', { allowedOrigins: ['https://app.example.com'] }),
    fromSocketIoHandshake, // keep socket.io working: explicit extractors replace its default too
  ],
});
```

CSRF check for a cookie-borne token:

- `GET`, `HEAD`, `OPTIONS` pass (every present `method` / `originalMethod` must be safe). Any other
  method passes only with `Sec-Fetch-Site: same-origin`, or an `Origin` exactly equal to an
  `allowedOrigins` entry. Everything else is 403 (`Origin: null`, cross-site, both headers missing).
- socket.io and `graphql-ws` handshakes, and GraphQL mutations, with a cookie token are always
  checked, whatever the method.
- `allowedOrigins` entries are exact canonical origins (`https://app.example.com`: no path, trailing
  slash, wildcard or default port; http / https only). Anything else throws `invalid allowed origin`
  when `fromCookie` is called. A bad cookie name throws `invalid cookie name`.
- CSRF on and no `allowedOrigins` boots with a warning (`Cookie extractor without allowedOrigins: browsers that do
  not send Sec-Fetch-Site will be refused`). List the front-end origins.
- `csrf: false` disables the check. Never for a browser app unless every auth cookie is `SameSite=Strict`
  or another CSRF defence is in place.
- **Only an extractor returned by `fromCookie` and passed directly in `extractors` is CSRF-checked.**
  The guard recognises it by its `cookie` property. A wrapper (`req => cookieExtractor(req)`), or a
  custom extractor reading `req.cookies`, silently gets no CSRF check.
- A Bearer token is never CSRF-checked.
- Routes with a cookie of the app itself (login form, console with sessions) are not covered by the
  extractor check. Use `@UseGuards(new CsrfGuard({ allowedOrigins: ['https://app.example.com'] }))`: same
  rule, 403 otherwise. As an `APP_GUARD` it also refuses non-browser clients (they send neither header),
  so exempt those routes in a subclass. It authenticates nobody and `@Public()` does not turn it off.
  On socket.io it checks each message, **not the connection**: refuse foreign origins with the
  `allowRequest` option of socket.io. Nest 11: an `APP_GUARD` does not reach gateways, add
  `@UseGuards(new CsrfGuard({ allowedOrigins }))` to each.

Set the cookie yourself (the library only reads it): `HttpOnly`, `Secure`, `SameSite=Lax` or
`Strict`, `Path=/`, no `Domain`, and a `__Host-` name. Keep `GET` handlers free of side effects, and
refuse GraphQL mutations over `GET`. `fromCookie` parses the `Cookie` header itself (no
`cookie-parser`); a duplicated cookie name is no token. ML-DSA-65 tokens (about 4.7 KB) do not fit in a
cookie: use the header.

## 7. GraphQL

- Configure the GraphQL module with `context: ({ req }) => ({ req })`. Without `req` the guard answers
  401.
- With `graphql-ws` use `context: ({ req, extra }) => ({ req: req ?? extra?.request })`, so that the
  token is read from the headers of the upgrade request. For a token in `connectionParams`, keep the
  first form and pass an extractor of your own that reads `req.connectionParams`.
- If your `context` builds `req` itself for HTTP, copy `method` too: without it `req` is treated as a
  `graphql-ws` connection, and `@CurrentUser()` does not return a user your app set on it.
- The user is stored on `req.user`; `@CurrentUser()` works in resolvers. On `graphql-ws` `req` is
  shared by the whole connection: use `@CurrentUser()`, which is per operation; `req.user` is only the
  last verified user. `@CurrentUser()` does not return a user your app sets on `req` itself (connect
  hook or context function): read `req.user` from the GraphQL context.
- Subscriptions are always denied (401) unless the resolver is `@Public()`.

## 8. socket.io gateways: Nest 11 vs 12

| | Nest 12 | Nest 11 |
|---|---|---|
| Global guard on `@SubscribeMessage` handlers | Yes | **No**: no `APP_GUARD` runs on gateways |
| What to add | Nothing (adding `@UseGuards` runs the pipeline twice) | `@UseGuards(JwtAuthGuard)` (issuer) or `@UseGuards(JwtClientAuthGuard)` (resource server) on every gateway |
| `handleConnection` | Never guarded | Never guarded |

On Nest 11 with the global guard on, boot warns once, naming each gateway that has a message handler
neither `@Public()` nor behind `JwtAuthGuard` / `JwtClientAuthGuard`. A throttler or other guard does
not count.

Nest 11 issuer app (per-route guards ignore `@Public()`, so public handlers go in a separate gateway):

```ts
import { UseGuards } from '@nestjs/common';
import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';
import { CurrentUser, JwtAuthGuard, Public, type JwtPayload } from '@mik3dev/nestjs-auth';

@UseGuards(JwtAuthGuard) // Nest 11 only; on Nest 12 the global guard already covers this
@WebSocketGateway({ namespace: 'events' })
export class EventsGateway {
  @SubscribeMessage('whoami')
  whoami(@CurrentUser() user: JwtPayload | undefined): { sub: string | undefined } {
    return { sub: user?.sub };
  }
}

@WebSocketGateway({ namespace: 'public' })
export class PublicGateway {
  @Public() // no guard on this gateway; @Public() also keeps the Nest 11 boot warning quiet
  @SubscribeMessage('ping')
  ping(): string {
    return 'pong';
  }
}
```

- Every message is verified from the handshake token. A client can connect without a token (guards do
  not run on `handleConnection`); its guarded messages are refused. To refuse the connection itself,
  check the handshake in `handleConnection` and disconnect.
- Denials are `WsException('Unauthorized')` / `WsException('Forbidden')` /
  `WsException('Service Unavailable')` (sent as an `exception` event) when `@nestjs/websockets` is installed, else the HTTP exceptions.
- `@CurrentUser()` is per message: matched by the message payload object, so a message never sees
  another message's user. A non-object payload (a string or number) or a `@Public()` message gets
  `undefined`.
- `client.data.user` is the last verified user of the connection, not proof for the current message.

## 9. Microservices and other transports

`connectMicroservice()` apps get no global guards unless `{ inheritAppConfig: true }` (Nest 11 and 12).
Where the guard runs on rpc it denies with 401 unless `@Public()`; `@CurrentUser()` is `undefined` in
rpc. Raw `ws` and rpc token extraction are not supported.
