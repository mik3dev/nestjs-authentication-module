# @mik3dev/nestjs-auth

> **Status: alpha.** The API will change before 1.0. See the [revamp design](../../docs/specs/2026-12-13-revamp-design.md).

JWT authentication for NestJS services: an **issuer** module that signs and validates tokens and publishes a JWKS, and a **resource-server** module that only validates them.

- RS256 access and refresh tokens, kept apart by a `token_use` claim
- `/.well-known/jwks.json` endpoint (cacheable)
- Remote JWKS validation with a flood-resistant key cache
- Options validated at boot: misconfiguration fails fast instead of silently weakening checks
- Guards and a `@GetUser()` decorator

## Installation

```bash
pnpm add @mik3dev/nestjs-auth @nestjs/jwt @nestjs/passport passport passport-jwt jwks-rsa
# or
npm install @mik3dev/nestjs-auth @nestjs/jwt @nestjs/passport passport passport-jwt jwks-rsa
```

Requires Node.js >= 22.12 and NestJS 11 or 12.

### Migrating from `nestjs-authentication-module`

Change the import path, then check the breaking changes of `1.0.0-alpha`:

```diff
- import { AuthenticationModule } from 'nestjs-authentication-module';
+ import { AuthenticationModule } from '@mik3dev/nestjs-auth';
```

- `accessTokenExpiresIn` and `refreshTokenExpiresIn` are required.
- Options are validated at boot (see [Validation](#validation)).
- Tokens must carry `sub` and `exp`. Access and refresh tokens are no longer interchangeable. Tokens issued by 0.x carry no `token_use` and are rejected everywhere (re-login needed).
- `jwksUrl` must be `https` (or set `allowInsecureJwksUrl` for local development).

## Issuer (auth service)

```typescript
import { Module } from '@nestjs/common';
import { AuthenticationModule } from '@mik3dev/nestjs-auth';

@Module({
  imports: [
    AuthenticationModule.register({
      privateKey: process.env.JWT_PRIVATE_KEY!, // RSA >= 2048 bits, PEM
      publicKey: process.env.JWT_PUBLIC_KEY!,   // must match privateKey
      issuer: 'https://auth.example.com',
      audience: 'orders-api',                  // unique per service
      accessTokenExpiresIn: '15m',
      refreshTokenExpiresIn: '7d',
    }),
  ],
})
export class AppModule {}
```

With configuration from DI (the factory runs once):

```typescript
import { ConfigModule, ConfigService } from '@nestjs/config';

AuthenticationModule.registerAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    privateKey: config.getOrThrow('JWT_PRIVATE_KEY'),
    publicKey: config.getOrThrow('JWT_PUBLIC_KEY'),
    issuer: config.getOrThrow('JWT_ISSUER'),
    audience: config.getOrThrow('JWT_AUDIENCE'),
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
  }),
});
```

### Issuing and refreshing tokens

```typescript
import { Controller, Get, Post, UseGuards } from '@nestjs/common';
import {
  AuthenticationService,
  GetUser,
  JwtAuthGuard,
  JwtRefreshGuard,
  type JwtPayload,
} from '@mik3dev/nestjs-auth';

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthenticationService) {}

  @Post('login')
  async login() {
    const userId = '42'; // after verifying the user's credentials
    return {
      access_token: await this.auth.signAccessToken({ sub: userId }),
      refresh_token: await this.auth.signRefreshToken({ sub: userId }),
    };
  }

  // Body: { "refresh_token": "<token>" }
  @Post('refresh')
  @UseGuards(JwtRefreshGuard)
  async refresh(@GetUser('sub') sub: string) {
    return { access_token: await this.auth.signAccessToken({ sub }) };
  }

  @Get('me')
  @UseGuards(JwtAuthGuard)
  me(@GetUser() user: JwtPayload) {
    return user;
  }
}
```

`signAccessToken` / `signRefreshToken` set `iss`, `aud`, `iat`, `exp` and `token_use` themselves; values for those claims in your payload are ignored.

## Resource server

```typescript
import { AuthenticationClientModule } from '@mik3dev/nestjs-auth';

AuthenticationClientModule.register({
  jwksUrl: 'https://auth.example.com/.well-known/jwks.json', // or publicKey: '<PEM>'
  issuer: 'https://auth.example.com',
  audience: 'orders-api',
});
```

`registerAsync` takes the same `imports` / `inject` / `useFactory` shape as above.

```typescript
@Get('orders')
@UseGuards(JwtClientAuthGuard)
orders(@GetUser('sub') userId: string) {}
```

The resource server accepts only `token_use: access`. To also accept tokens from a third-party issuer that does not set `token_use`, pass `allowMissingTokenUse: true`; refresh tokens are rejected either way. `iss`, `aud`, `sub`, `exp` and the signature are always checked.

The remote key set is cached for 10 minutes and refetched at most once every 30 seconds, so tokens with random `kid`s cannot exhaust the JWKS budget and lock out valid users. Known keys are served while a stale set refreshes in the background; if the JWKS is unreachable the cached keys stay in use and a warning is logged.

## Validation

At boot (in `register`, or when the `registerAsync` factory resolves) the module throws if:

- `issuer` or `audience` is missing or empty (otherwise the `iss`/`aud` checks would be silently skipped)
- a key is not a valid PEM, is not RSA, or is shorter than 2048 bits
- `publicKey` does not match `privateKey`
- the PEM contains literal `\n` sequences (common with env vars) instead of real newlines
- an `expiresIn` is missing, not positive, or a digit-only string (`"900"` means 900 ms to jsonwebtoken; use `900` or `"15m"`)
- the resource server has neither `publicKey` nor `jwksUrl`, or `jwksUrl` is not `https` (unless `allowInsecureJwksUrl: true`)

Error messages name the offending option and never include key material.

## API

| Export | Purpose |
|---|---|
| `AuthenticationModule.register(options)` / `.registerAsync(asyncOptions)` | Issuer module |
| `AuthenticationClientModule.register(options)` / `.registerAsync(asyncOptions)` | Resource-server module |
| `AuthenticationService` | `signAccessToken(payload)`, `signRefreshToken(payload)` → `Promise<string>` |
| `JwtAuthGuard` | Issuer routes, `Authorization: Bearer <access token>` |
| `JwtRefreshGuard` | Refresh route, body field `refresh_token` |
| `JwtClientAuthGuard` | Resource-server routes |
| `@GetUser(property?)` | The validated payload, or one of its claims; `undefined` without a guard |
| `JwksController` | `GET /.well-known/jwks.json`, `Cache-Control: public, max-age=300` |

### `AuthModuleOptions`

| Option | Type | Notes |
|---|---|---|
| `privateKey` | `string` | RSA PEM, >= 2048 bits |
| `publicKey` | `string` | RSA PEM matching `privateKey` |
| `issuer` | `string` | `iss` claim |
| `audience` | `string` | `aud` claim; use one per service |
| `accessTokenExpiresIn` | `string \| number` | e.g. `'15m'` or seconds |
| `refreshTokenExpiresIn` | `string \| number` | e.g. `'7d'` or seconds |

### `AuthClientModuleOptions`

| Option | Type | Notes |
|---|---|---|
| `publicKey` | `string?` | RSA PEM; alternative to `jwksUrl` |
| `jwksUrl` | `string?` | https JWKS URL; wins if both are set |
| `allowInsecureJwksUrl` | `boolean?` | Allow `http` JWKS; local development only |
| `allowMissingTokenUse` | `boolean?` | Accept tokens without `token_use` (third-party issuers) |
| `issuer` | `string` | Expected `iss` |
| `audience` | `string` | Expected `aud` |

## Known limitations (planned)

- **Do not import `AuthenticationModule` and `AuthenticationClientModule` in the same app**, and do not define your own Passport strategy named `'jwt'`: strategy names are global in Passport and currently collide. Unique names land in phase 2.
- Refresh tokens are stateless JWTs: no rotation, revocation or logout yet (phase 3, opaque rotating tokens).
- One signing key with a fixed `kid`; key rotation and Ed25519 arrive with the phase 2 key store.
- `@GetUser()` supports HTTP contexts only.

## License

MIT
