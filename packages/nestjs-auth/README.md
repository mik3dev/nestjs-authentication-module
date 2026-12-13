# @mik3dev/nestjs-auth

> **Status: alpha.** The API will change before 1.0. See the [revamp design](../../docs/specs/2026-12-13-revamp-design.md).

JWT authentication for NestJS services: an **issuer** module that signs and validates tokens and publishes a JWKS, and a **resource-server** module that only validates them.

- Ed25519 by default (also ES256, ES384, PS256, RS256), built on [jose](https://github.com/panva/jose) through [`@mik3dev/auth-crypto`](../auth-crypto)
- Access and refresh tokens, kept apart by a `token_use` claim
- Key rotation without downtime: a `next` key is published before it signs
- `/.well-known/jwks.json` endpoint (cacheable)
- Remote JWKS validation with a flood-resistant key cache, timeouts and a size cap
- Options validated at boot: misconfiguration fails fast instead of silently weakening checks
- Native guards (no Passport) and a `@GetUser()` decorator

## Installation

```bash
pnpm add @mik3dev/nestjs-auth
# or
npm install @mik3dev/nestjs-auth
```

Requires Node.js >= 22.12 and NestJS 11 or 12. Passport, `@nestjs/jwt` and `jwks-rsa` are not needed.

### Migrating from `nestjs-authentication-module`

Change the import path, then check the breaking changes:

```diff
- import { AuthenticationModule } from 'nestjs-authentication-module';
+ import { AuthenticationModule } from '@mik3dev/nestjs-auth';
```

Breaking changes since `1.0.0-alpha.0`:

- `privateKey` / `publicKey` options are gone. Use `keys: [{ privateKey }]` (issuer) or `keys: [{ publicKey }]` (client), or `keyStore` on the issuer.
- The default algorithm is `Ed25519`, not RS256. RS256 keys keep working; pass them in `keys` (the algorithm is inferred).
- The `kid` is now the RFC 7638 thumbprint of the public key, not `auth-key-1`. Keys are matched by `kid`, so a resource server still on the old release cannot validate tokens from the new issuer. Upgrade resource servers first.
- Passport strategies are removed (`JwtStrategy`, `RefreshStrategy`, `JwtClientStrategy`). Use the guards (`JwtAuthGuard`, `JwtRefreshGuard`, `JwtClientAuthGuard`). `@nestjs/jwt`, `@nestjs/passport`, `passport`, `passport-jwt` and `jwks-rsa` are no longer dependencies. Remove them unless your app uses them.
- A remote JWKS requires a `kid` in the token header.
- The issuer and client modules can now be imported in the same app.
- An issuer key passed as a JWK that already carries a `kid` now uses that `kid`, not the thumbprint. Remove the `kid` member (or set `kid` explicitly) to keep thumbprint kids.
- Both modules are global, and each can be registered only once per application: a second registration fails boot.

Breaking changes since `0.x`:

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
      // Ed25519 PKCS#8 PEM (or an EC / RSA key, or a JWK JSON string)
      keys: [{ privateKey: process.env.JWT_PRIVATE_KEY! }],
      issuer: 'https://auth.example.com',
      audience: 'orders-api',                  // unique per service
      accessTokenExpiresIn: '15m',
      refreshTokenExpiresIn: '7d',
    }),
  ],
})
export class AppModule {}
```

Both modules are **global**: register each once per application (a second registration of the same module fails boot), normally in the root module, and `JwtAuthGuard`, `JwtRefreshGuard`, `JwtClientAuthGuard` and `AuthenticationService` work in every feature module without importing the auth module again (as the Passport strategies of the old release did).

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

### Keys, `keyStore` and rotation

Pass either `keys` or `keyStore`, not both.

- `keys`: `KeyInput[]`, each `{ privateKey?, publicKey?, alg?, status?, kid? }` with PEM or JWK JSON. `status` is `'active'` (default), `'next'` or `'retiring'`. Exactly one key must be `active`, and it needs a `privateKey`. `next` and `retiring` keys only need a public key. `alg` is inferred from the key. `kid` defaults to the RFC 7638 thumbprint; set it only to match an existing provider kid. Duplicate keys (same `kid`) fail boot. A `retiring` key never keeps its `privateKey`.
- `keyStore`: any `KeyStore` (`getActiveSigningKey`, `getVerificationKeys`, optional `rotate`). Built in: `StaticKeyStore` (what `keys` uses) and `MemoryKeyStore`. `getVerificationKeys()` runs on **every** verified request, so a custom store (KMS, database) must be cheap and cached in memory. If it throws, the request gets a 401 and `Key resolution failed` is logged at warn, at most once every 30 s (no token, key or error details).

The JWKS publishes `next`, `active` and `retiring` keys. The guards accept all of them.

#### Rotation runbook (`keys`, `StaticKeyStore`)

Static keys come from configuration, so a rotation is a sequence of deploys:

1. Add the new key with `status: 'next'` (public key is enough, but give the private key so the next deploy only flips statuses). Deploy.
2. Wait at least 15 minutes: a resource server caches the JWKS for up to 10 minutes and the endpoint is cached for 5 more (`Cache-Control: max-age=300`). Now every client knows the new key.
3. Promote the new key to `active` and set the old one to `retiring`. Deploy. New tokens are signed with the new key and already accepted everywhere.
4. After the longest token lifetime (the refresh token TTL, e.g. 7 days) remove the `retiring` key and deploy.

Do not rotate again within 15 minutes of step 1: a back-to-back rotation promotes a key that clients have not seen yet, which defeats the `next` pre-publication. Keep the rotation interval well above the client JWKS cache time.

Revocation: after you remove a key, resource servers may keep honouring it for up to `maxAgeMs` (10 min), and up to `maxStaleMs` (1 h) if the JWKS endpoint is unreachable. For a compromised key, also shorten token TTLs and redeploy the clients.

#### `MemoryKeyStore`

```typescript
import { MemoryKeyStore } from '@mik3dev/nestjs-auth';

const keyStore = await MemoryKeyStore.generate({ gracePeriodMs: 7 * 24 * 3_600_000 }); // alg defaults to Ed25519
AuthenticationModule.register({ keyStore, issuer, audience, accessTokenExpiresIn: '15m', refreshTokenExpiresIn: '7d' });
await keyStore.rotate(); // the `next` key becomes `active`, the old one `retiring` until gracePeriodMs passes
```

Keys are generated at boot and live only in memory. They are lost on restart (every issued token becomes invalid) and are not shared between instances, so a multi-instance deployment would serve different JWKS from each. Use it for development, tests and single-instance services where that is acceptable; otherwise use `keys` or a KMS-backed `KeyStore`. Set `gracePeriodMs` to at least the longest token lifetime you want to survive a rotation. Rotations must be at least 15 minutes apart, for the same reason as the static runbook: clients cache the JWKS. `gracePeriodMs` should be at least `refreshTokenExpiresIn` (grace = longest token TTL); this is not enforced.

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
@Get('orders')
@UseGuards(JwtClientAuthGuard)
orders(@GetUser('sub') userId: string) {}
```

The resource server accepts only `token_use: access`. To also accept tokens from a third-party issuer that does not set `token_use`, pass `allowMissingTokenUse: true`; refresh tokens are rejected either way. `iss`, `aud`, `sub`, `exp` and the signature are always checked.

#### Remote JWKS behaviour

- The whole key set is cached for 10 minutes and refetched at most once every 30 seconds, so tokens with random `kid`s cannot exhaust the JWKS budget and lock out valid users.
- Known keys are served while a stale set refreshes in the background. If a refresh fails, the cached keys stay in use and a warning (`JWKS refresh failed: ...`) is logged. The same warning is logged when the very first fetch fails (wrong or unreachable URL), and tokens are answered with 401 meanwhile.
- **Fail closed after 1 hour.** If no refresh succeeds for `maxStaleMs` (1 h), the cached set is dropped and every token is rejected until a refresh works. Blocking the endpoint cannot keep a revoked or compromised key valid forever.
- Fetches time out after 5 s, the body is capped at 64 KiB, redirects are refused, and keys with private members, no `kid`, a duplicate `kid` or an unsupported algorithm are skipped.
- **JWKs without `alg` are skipped**, as are JWKs with `use` other than `sig` or `key_ops` without `verify`. Some providers (for example Microsoft Entra ID) omit `alg` from their JWKS. For those issuers use local `keys` with each provider key's `kid`, because their kids are not our thumbprints:

  ```typescript
  AuthenticationClientModule.register({
    keys: [{ publicKey: providerKeyPem, alg: 'RS256', kid: '<provider kid>' }],
    issuer: 'https://login.microsoftonline.com/<tenant>/v2.0',
    audience: '<app id>',
    allowMissingTokenUse: true,
  });
  ```

  Update the list when the provider rotates its keys.
- Tokens must carry a `kid` and a header `alg` that is in `algorithms`; a key is only used with the `alg` it was published for.

Restrict the accepted algorithms with `algorithms: ['ES256']` when you know what the issuer uses.

## Validation

At boot (in `register`, or when the `registerAsync` factory resolves) the module throws if:

- `issuer` or `audience` is missing or empty (otherwise the `iss`/`aud` checks would be silently skipped)
- both or neither of `keys` / `keyStore` (issuer) or `keys` / `jwksUrl` (client) are set
- a key is not a valid PEM or JWK, does not match its `alg`, uses an algorithm outside the allow-list (`Ed25519`, `ES256`, `ES384`, `PS256`, `RS256`), or is an RSA key shorter than 2048 bits (2048 to 3071 bits is accepted with a boot warning)
- the issuer has no single `active` key with a `privateKey`, or two keys share a `kid`, or one key is configured under two kids
- `AuthenticationModule` or `AuthenticationClientModule` is registered more than once in the application
- `privateKey` and `publicKey` of one entry do not match
- a resource server's `keys` include a `privateKey` (it only verifies)
- the PEM contains literal `\n` sequences (common with env vars) instead of real newlines
- an `expiresIn` is missing, not positive, or a digit-only string (`"900"` is ambiguous; use `900` or `"15m"`)
- `jwksUrl` is not `https` (`allowInsecureJwksUrl: true` allows `http` only, never `file:` or `data:`)
- `allowMissingTokenUse` or `allowInsecureJwksUrl` is set to anything but `true` / `false` (the string `"false"` fails boot instead of enabling the weaker rule)

Error messages name the offending option and never include key material.

## API

| Export | Purpose |
|---|---|
| `AuthenticationModule.register(options)` / `.registerAsync(asyncOptions)` | Issuer module |
| `AuthenticationClientModule.register(options)` / `.registerAsync(asyncOptions)` | Resource-server module |
| `AuthenticationService` | `signAccessToken(payload)`, `signRefreshToken(payload)` → `Promise<string>` |
| `StaticKeyStore`, `MemoryKeyStore`, `KeyStore`, `KeyInput`, `ManagedKey`, `PublicJwk`, `importKey`, `KeyError`, `TokenError`, `SIGNING_ALGORITHMS` | Re-exported from `@mik3dev/auth-crypto` |
| `JwtAuthGuard` | Issuer routes, `Authorization: Bearer <access token>` |
| `JwtRefreshGuard` | Refresh route, body field `refresh_token` |
| `JwtClientAuthGuard` | Resource-server routes |
| `@GetUser(property?)` | The validated payload, or one of its claims; `undefined` without a guard |
| `JwksController` | `GET /.well-known/jwks.json`, `Cache-Control: public, max-age=300` |

### `AuthModuleOptions`

| Option | Type | Notes |
|---|---|---|
| `keys` | `KeyInput[]?` | Static keys; one `active` with a `privateKey`. Exactly one of `keys` / `keyStore` |
| `keyStore` | `KeyStore?` | For example `MemoryKeyStore` |
| `issuer` | `string` | `iss` claim |
| `audience` | `string` | `aud` claim; use one per service |
| `accessTokenExpiresIn` | `string \| number` | e.g. `'15m'` or seconds |
| `refreshTokenExpiresIn` | `string \| number` | e.g. `'7d'` or seconds |
| `clockToleranceSec` | `number?` | Allowed skew for `exp` / `nbf`. Default 0, max 300 |

### `AuthClientModuleOptions`

| Option | Type | Notes |
|---|---|---|
| `keys` | `KeyInput[]?` | The issuer's public keys (with `kid` for third-party providers). Exactly one of `keys` / `jwksUrl` |
| `jwksUrl` | `string?` | https JWKS URL |
| `allowInsecureJwksUrl` | `boolean?` | Allow `http` JWKS; local development only. Must be a boolean |
| `algorithms` | `SigningAlgorithm[]?` | Accepted algorithms. Default: the whole allow-list |
| `allowMissingTokenUse` | `boolean?` | Accept tokens without `token_use` (third-party issuers). Must be a boolean |
| `issuer` | `string` | Expected `iss` |
| `audience` | `string` | Expected `aud` |
| `clockToleranceSec` | `number?` | Allowed skew for `exp` / `nbf`. Default 0, max 300 |

## Known limitations (planned)

- Refresh tokens are stateless JWTs: no rotation, revocation or logout yet (phase 3, opaque rotating tokens).
- `MemoryKeyStore` is not shared across instances and does not survive restarts. It has no emergency revoke: to drop a compromised key, restart (which invalidates every token) or use `StaticKeyStore` and remove the key.
- The `typ` header check (`at+jwt`) and per-token audience are planned for phase 3.
- The modules are always global; there is no `isGlobal: false` option.
- `@GetUser()` supports HTTP contexts only.
- Register each module once per application. Validating tokens from several issuers with several `AuthenticationClientModule` registrations is not supported yet (named registrations planned for phase 4).

## License

MIT
