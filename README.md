# nestjs-auth

[![CI](https://github.com/mik3dev/nestjs-authentication-module/actions/workflows/ci.yml/badge.svg)](https://github.com/mik3dev/nestjs-authentication-module/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/mik3dev/nestjs-authentication-module/blob/main/LICENSE)

Security-first JWT authentication for [NestJS](https://nestjs.com) 11 and 12: an issuer module that signs short-lived access tokens and rotates opaque refresh tokens, a resource-server module that validates them (locally or through a remote JWKS), and native guards and decorators, with framework-agnostic packages for password hashing and envelope encryption. No Passport, no `@nestjs/jwt`, one runtime crypto dependency (`jose`).

Status: **alpha** (`1.0.0-alpha.N`, published to npm as `latest` until there is a stable version). The API can still change between alphas; see [Versioning](#versioning) for what `1.0.0` will guarantee.

## Packages

| Package | Purpose | Node |
|---|---|---|
| [`@mik3dev/nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/nestjs-auth) | NestJS modules (issuer, resource server), guards, decorators, JWKS; `/envelope` and `/password` subpaths | `>=22.12.0` |
| [`@mik3dev/auth-crypto`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-crypto) | Framework-agnostic JWT signing and verification, key stores, remote JWKS (the only package that touches `jose`) | `>=22.12.0` |
| [`@mik3dev/auth-password`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-password) | Native argon2id hashing with pepper, length policy, HIBP check, generators; no runtime dependencies | `>=24.7.0` |
| [`@mik3dev/auth-envelope`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-envelope) | Envelope encryption (AES-256-GCM, AES-KW or X-Wing post-quantum KEK) for secrets at rest; no runtime dependencies. Needs OpenSSL `>=3.5` (ML-KEM), even for AES-KW | `>=24.7.0` |

## Highlights

- Ed25519 access tokens by default (ES256, ES384, PS256, RS256 also allowed); ML-DSA-65 signing is opt-in and needs Node `>=24.7.0` with OpenSSL `>=3.5`.
- Key rotation by `kid` with a published `next` key, served from `GET /.well-known/jwks.json`.
- Opaque, rotating refresh tokens stored only as SHA-256 hashes, with reuse detection that revokes the whole family.
- Access-token revocation by `jti` with a pluggable store.
- Routes are closed by default: a global guard plus `@Public`, `@Roles`, `@Scopes`, `@RequireAmr` and `@CurrentUser` over HTTP, GraphQL and socket.io.
- Cookie token source with CSRF protection.
- argon2id passwords with a versioned pepper, plus envelope encryption with X-Wing KEKs. X-Wing gives confidentiality only: a holder of the `publicKey` can seal values the secret key opens as genuine, so keep the public key restricted and put a version in the context ([security model](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-envelope#security-model)).

## Compatibility

| | Support |
|---|---|
| NestJS | `^11.0.0 \|\| ^12.0.0` (Nest 11 on CommonJS, Nest 12 on ESM; both tested against the built packages) |
| Node, `nestjs-auth` and `auth-crypto` | `>=22.12.0` |
| Node, `auth-password` | `>=24.7.0` |
| Node, `auth-envelope` | `>=24.7.0` with OpenSSL `>=3.5` (ML-KEM; the whole package, not only X-Wing) |
| ML-DSA-65 signing (opt-in, `nestjs-auth` / `auth-crypto`) | Node `>=24.7.0` with OpenSSL `>=3.5` |

## Install

```bash
pnpm add @mik3dev/nestjs-auth
```

`@mik3dev/auth-password` and `@mik3dev/auth-envelope` are optional peers, needed only for the `/password` and `/envelope` subpaths.

## Quick start

An issuer: register the module, then issue a session after you have verified the user's credentials. Every route is closed unless it is marked `@Public()`.

```ts
import { Body, Controller, HttpCode, Module, Post } from '@nestjs/common';
import { AuthenticationModule, AuthenticationService, Public } from '@mik3dev/nestjs-auth';

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthenticationService) {}

  @Public() // login and refresh take no access token
  @Post('login')
  async login() {
    const user = { id: '42' }; // after verifying the user's credentials
    return this.auth.issueSession(user.id, { amr: ['pwd'] });
    // { accessToken, refreshToken, tokenType: 'Bearer', expiresIn, refreshExpiresIn }
  }

  @Public()
  @Post('refresh')
  @HttpCode(200)
  refresh(@Body('refresh_token') refreshToken: string) {
    return this.auth.refreshSession(refreshToken); // 401 on any token failure
  }
}

@Module({
  imports: [
    AuthenticationModule.register({
      // Ed25519 PKCS#8 PEM from your secret store (or an EC / RSA key, or a JWK JSON string)
      keys: [{ privateKey: process.env.JWT_PRIVATE_KEY! }],
      issuer: 'https://auth.example.com',
      audience: 'orders-api',
      accessTokenExpiresIn: '15m',
      refreshTokenExpiresIn: '7d',
    }),
  ],
  controllers: [AuthController],
})
export class AuthAppModule {}
```

For development and tests the issuer can generate its own keys in memory (lost on restart, not shared between instances):

```ts
import { Module } from '@nestjs/common';
import { AuthenticationModule, MemoryKeyStore } from '@mik3dev/nestjs-auth';

@Module({
  imports: [
    AuthenticationModule.registerAsync({
      // an async factory works in CommonJS (Nest 11) and ESM (Nest 12) alike
      useFactory: async () => ({
        keyStore: await MemoryKeyStore.generate({ gracePeriodMs: 7 * 24 * 3_600_000 }),
        issuer: 'https://auth.example.com',
        audience: 'orders-api',
        accessTokenExpiresIn: '15m',
        refreshTokenExpiresIn: '7d',
      }),
    }),
  ],
})
export class DevAuthModule {}
```

A resource server validates the tokens against the issuer's JWKS and protects its routes:

```ts
import { Controller, Get, Module, Post } from '@nestjs/common';
import { AuthenticationClientModule, CurrentUser, Public, Roles, type JwtPayload } from '@mik3dev/nestjs-auth';

@Controller()
export class OrdersController {
  @Public() // no token needed
  @Get('health')
  health() {
    return { ok: true };
  }

  @Get('me') // closed by default: needs a valid access token
  me(@CurrentUser() user: JwtPayload) {
    return user;
  }

  @Roles('admin')
  @Post('orders')
  create() {
    return { created: true };
  }
}

@Module({
  imports: [
    AuthenticationClientModule.register({
      jwksUrl: 'https://auth.example.com/.well-known/jwks.json',
      issuer: 'https://auth.example.com',
      audience: 'orders-api',
    }),
  ],
  controllers: [OrdersController],
})
export class OrdersModule {}
```

The refresh-token store defaults to `MemoryRefreshTokenStore`, which is single-process (the issuer warns at boot): production needs a persistent `refreshTokenStore`, plus a `revocationStore` if you want to revoke access tokens before `exp`.

Both modules are global and must be registered once per application. Registering the issuer and the resource-server module in the same app with the global guard on fails at `app.init()`: set `globalGuard: false` on one of them and mark that module's routes `@UseClientAuth()` / `@UseIssuerAuth()`. The [`@mik3dev/nestjs-auth` README](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/nestjs-auth) covers sessions, key rotation, revocation, cookies and CSRF, `validateUser`, the `/envelope` and `/password` subpaths, and the validation rules.

## AI coding assistants

The repo ships an agent skill, `nestjs-auth` (`skills/nestjs-auth`), that teaches coding assistants how to set up and use these packages. It works with Claude Code, Cursor, GitHub Copilot and the other agents the [skills CLI](https://github.com/vercel-labs/skills) supports.

```bash
# install into the agents you pick
npx skills add mik3dev/nestjs-authentication-module

# only Claude Code
npx skills add mik3dev/nestjs-authentication-module -a claude-code

# pin to a release tag (v1.0.0-alpha.3 or later; earlier tags have no
# skill) or to a full commit SHA
npx skills add mik3dev/nestjs-authentication-module@v1.0.0-alpha.3
```

For public repos the skills CLI sends install telemetry (source repo, skill names, agents) to skills.sh. Set `DISABLE_TELEMETRY=1` or `DO_NOT_TRACK=1` to turn it off.

## Versioning

The four packages are released together with the same version. From `1.0.0` on they follow [semver](https://semver.org): a breaking change to anything in the first list needs a new major version.

**Stable:**

- What the packages and the `/envelope` and `/password` subpaths export: names, options, default values and types.
- The documented behaviour: HTTP status codes, boot validation, the claims of the access token, and what `KeyStore`, `RefreshTokenStore` and `TokenRevocationStore` must do. A method added to one of these interfaces is optional. So is a field added to `SessionData`, which is where new session data goes: a store has to save `session` whole, as one JSON value, or the new field is lost.
- Stored data: password hashes and sealed values written by one `1.x` version can be read by the later ones.
- Support for the Node.js and NestJS versions that their own projects still maintain. Dropping one that reached its end of life can be a minor version.

**Not covered, can change in a minor or patch version:**

- The text of errors and log lines. Rely on the error class, the HTTP status or the documented codes (such as `problems` in the password check).
- The constructors of the classes that Nest builds (`AuthenticationService`, `PasswordService`, the guards, the modules, `JwksController`). Get them by injection. `new CsrfGuard(options)` is the exception: it is covered, and so is overriding its `canActivate`.
- New members of open lists: `AuthEvent` types, password `problems`, access-token claims, signing algorithms. Give a `switch` over them a `default`, and do not rely on having listed them all. `algorithms` defaults to every supported algorithm; set it if you want a fixed list.
- Anything a package does not export, and `assertDistinctKeys` of `@mik3dev/auth-crypto`, which is exported only for `@mik3dev/nestjs-auth`.

A security fix may, in any version, reject input that was accepted before or raise a security default such as the argon2id cost or the minimum key size. The changelog says so when it happens.

## Learn more

- Package READMEs: [`nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/nestjs-auth), [`auth-crypto`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-crypto), [`auth-password`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-password), [`auth-envelope`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-envelope)
- [Runnable examples](https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples): an issuer, a resource server with a socket.io gateway, and an end-to-end suite ([guide](https://github.com/mik3dev/nestjs-authentication-module/blob/main/examples/README.md))
- [API reference](https://mik3dev.github.io/nestjs-authentication-module/)
- [Design spec](https://github.com/mik3dev/nestjs-authentication-module/blob/main/docs/specs/2026-12-13-revamp-design.md)
- [Security policy](https://github.com/mik3dev/nestjs-authentication-module/blob/main/SECURITY.md), [contributing](https://github.com/mik3dev/nestjs-authentication-module/blob/main/CONTRIBUTING.md), [releasing](https://github.com/mik3dev/nestjs-authentication-module/blob/main/docs/RELEASING.md)

## Migrating from `nestjs-authentication-module`

The old `nestjs-authentication-module` package is unmaintained and insecure (pre-revamp), and will be marked deprecated on npm. `@mik3dev/nestjs-auth` is a rewrite with no API compatibility, so do not port code call by call. Start from the quick start above, then move your user lookup and password checks to the new modules.

## Development

Requires Node.js 24 (`.nvmrc`) and pnpm. See [CONTRIBUTING](https://github.com/mik3dev/nestjs-authentication-module/blob/main/CONTRIBUTING.md).

```bash
pnpm install
pnpm lint && pnpm typecheck && pnpm test
pnpm test:scripts
pnpm build && pnpm test:compat
```

## License

[MIT](https://github.com/mik3dev/nestjs-authentication-module/blob/main/LICENSE)
