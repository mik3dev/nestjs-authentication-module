# Resource server

Covers `AuthenticationClientModule`, local `keys` vs a remote `jwksUrl`, remote JWKS behaviour, `audience` and `allowGenericTyp`.

A resource server only validates access tokens. It never signs, never holds a private key and has no
`AuthenticationService`. Use it for every API that trusts tokens from an issuer (our
`AuthenticationModule` app or a third-party identity provider).

Full app: https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/resource-api

## 1. Register the module

Register `AuthenticationClientModule` once, in the root module. It is global and installs a
default-on global guard: every route needs a valid token unless it is `@Public()`.

```ts
import { Module } from '@nestjs/common';
import { AuthenticationClientModule } from '@mik3dev/nestjs-auth';

@Module({
  imports: [
    AuthenticationClientModule.register({
      jwksUrl: 'https://auth.example.com/.well-known/jwks.json',
      issuer: 'https://auth.example.com', // must equal the issuer's `issuer`
      audience: 'example-api', // must equal the issuer's `audience`
    }),
  ],
})
export class AppModule {}
```

From DI or env, with the issuer's denylist (see section 4):

```ts
import { Module } from '@nestjs/common';
import { AuthenticationClientModule, type TokenRevocationStore } from '@mik3dev/nestjs-auth';

/** Your client for the store the issuer writes revocations to (Redis, SQL). */
declare const sharedRevocationStore: TokenRevocationStore;

export const REVOCATION_STORE = Symbol('REVOCATION_STORE');

// The factory's tokens must be visible to it: import the module that exports them (or make it @Global()).
@Module({
  providers: [{ provide: REVOCATION_STORE, useValue: sharedRevocationStore }],
  exports: [REVOCATION_STORE],
})
export class StoresModule {}

export const authClient = AuthenticationClientModule.registerAsync({
  imports: [StoresModule],
  inject: [REVOCATION_STORE],
  useFactory: (revocationStore: TokenRevocationStore) => ({
    jwksUrl: process.env.JWKS_URL ?? '',
    issuer: process.env.JWT_ISSUER ?? '',
    audience: process.env.JWT_AUDIENCE ?? '',
    revocationStore,
  }),
});
```

An empty string fails boot (`jwksUrl must be a valid URL`, `issuer must be a non-empty string`), which
is what you want for a missing variable.

### Options (`AuthClientModuleOptions`)

| Option | Required | Default | Notes |
|---|---|---|---|
| `jwksUrl` | one of `jwksUrl` / `keys` | | `https` only |
| `keys` | one of `jwksUrl` / `keys` | | Public keys only (`{ publicKey, alg?, kid? }`); a `privateKey` fails boot |
| `issuer` | yes | | Expected `iss` |
| `audience` | yes | | Expected `aud` |
| `allowInsecureJwksUrl` | no | `false` | Allows `http:` (never `file:` / `data:`). Local development only; must be a boolean |
| `algorithms` | no | all of `Ed25519`, `ES256`, `ES384`, `PS256`, `RS256`, `ML-DSA-65` | Non-empty subset; restrict it when you know the issuer's algorithm |
| `allowGenericTyp` | no | `false` | Third-party tokens (section 3); must be a boolean |
| `revocationStore` | no | none | The issuer's `jti` denylist |
| `clockToleranceSec` | no | `0` | Max `300` |
| `globalGuard` | no | `true` | `false` makes the global guard a no-op |
| `extractors` | no | Bearer (http), handshake (socket.io) | Replaces the defaults everywhere |
| `validateUser` | no | none | See routes-and-guards.md |

- `allowMissingTokenUse` was removed: setting it, even to `undefined`, fails boot. Use
  `allowGenericTyp`.
- The string `"false"` for a boolean option fails boot instead of enabling the weaker rule.
- Protect individual routes with `JwtClientAuthGuard`, never `JwtAuthGuard` (that one needs the
  issuer module and fails DI here).

## 2. Local `keys` vs `jwksUrl`

| | `jwksUrl` | `keys` |
|---|---|---|
| Rotation | Automatic: new `next` keys are fetched | Redeploy with the new public key before the issuer promotes it |
| Token needs `kid` | Yes, always | No (one key), but send it anyway |
| Use for | Our issuer, providers whose JWKS entries carry `alg` | Providers whose JWKS omits `alg` (for example Microsoft Entra ID) |

With local `keys` against our issuer, the `kid` matches automatically: both sides default to the
RFC 7638 thumbprint of the same public key. If the issuer set an explicit `kid`, set the same one here.

### Remote JWKS behaviour (fixed, not configurable through the module)

- The whole key set is cached. A known `kid` is served from cache; after 10 minutes the set is
  refreshed in the background (stale-while-revalidate).
- An unknown `kid` triggers a fetch, but fetches happen at most once per 30 s whatever kids tokens
  carry, so random kids cannot flood the issuer or lock out valid users.
- Fail closed: after 1 hour without a successful refresh the set is dropped and every token is 503
  until a fetch works. Blocking the endpoint cannot keep a removed key valid forever.
- Fetches time out after 5 s, the body is capped at 64 KiB, redirects are refused.
- Keys without `kid` or `alg`, with `alg` outside `algorithms`, with `use` other than `sig`, with
  `key_ops` lacking `verify`, with an RSA public exponent that is even or below 65537, with private members, or with a duplicated `kid` are skipped.
- A token's header `alg` must be in `algorithms` and equal the key's own `alg`.
- Every failed fetch (cold start included) logs warn `JWKS refresh failed: <reason>`, at most once per
  30 s. Reasons are fixed strings, listed in troubleshooting.md. During a cold-start failure tokens get 503.

Consequence for key removal: after the issuer drops a key, a resource server may accept it for up to
10 minutes, or up to 1 hour if the JWKS endpoint is unreachable.

## 3. Tokens from another issuer (`allowGenericTyp`)

Default (strict) mode accepts only what our issuer produces: header `typ: at+jwt`, and claims `sub`
(non-empty string), `exp`, `iat` and `jti`. `iss`, `aud`, `exp` and the signature are always checked.

`allowGenericTyp: true` also accepts:

- header `typ` `JWT` or no `typ` (any other `typ`, such as `refresh+jwt`, is always rejected);
- tokens without `iat` / `jti` (still type-checked when present; no `jti` means no revocation check).

In generic mode a present `token_use` claim must be `'access'`; `'id'`, `'refresh'` or anything else
is rejected, an absent one passes. An ID token without `token_use` but with a matching `aud` is
therefore accepted: set `audience` to a value ID tokens never carry (the API's own identifier, not the
client id) when the provider allows it.

Provider whose JWKS has no `alg` (local keys, each with the provider's `kid`):

```ts
import { AuthenticationClientModule } from '@mik3dev/nestjs-auth';

const tenant = process.env.ENTRA_TENANT_ID ?? '';

export const entraClient = AuthenticationClientModule.register({
  // PEM public keys copied from the provider's JWKS; update the list when the provider rotates.
  keys: [{ publicKey: process.env.ENTRA_KEY_1_PEM ?? '', alg: 'RS256', kid: process.env.ENTRA_KEY_1_KID ?? '' }],
  issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
  audience: process.env.ENTRA_API_AUDIENCE ?? '',
  algorithms: ['RS256'],
  allowGenericTyp: true,
});
```

Only one `AuthenticationClientModule` per app: validating tokens from several issuers at once is not
supported.

## 4. Revocation and logout

- Access tokens are valid until `exp`. An issuer's `revokeAccessToken` reaches this service only if
  `revocationStore` here reads the same data the issuer writes (a shared Redis or SQL table). With a
  `MemoryTokenRevocationStore` here, issuer revocations are never seen.
- The check runs on every request after the claims. A store that throws, or answers anything but a boolean, is 503 plus warn
  `Revocation check failed` (at most once per 30 s).
- Give the resource server read-only access to the denylist; it never needs to write. The example
  shows a least-privilege Postgres role:
  https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/resource-api
- Refresh tokens never reach a resource server: it cannot refresh or revoke sessions.

## 5. Using the user in handlers

```ts
import { Controller, Get } from '@nestjs/common';
import { CurrentUser, Public, Roles, Scopes } from '@mik3dev/nestjs-auth';

@Controller('notes')
export class NotesController {
  @Get() // closed by the global guard
  list(@CurrentUser('sub') owner: string): { owner: string } {
    return { owner };
  }

  @Roles('admin')
  @Get('admin')
  admin(): { ok: true } {
    return { ok: true };
  }

  @Scopes('reports:read')
  @Get('reports')
  reports(): { ok: true } {
    return { ok: true };
  }

  @Public()
  @Get('health')
  health(): { ok: true } {
    return { ok: true };
  }
}
```

Guards, cookies, GraphQL, socket.io, Nest 11 gateways: routes-and-guards.md.

## 6. Checklist

- [ ] `issuer` and `audience` equal the issuer's values exactly.
- [ ] `jwksUrl` is https; `allowInsecureJwksUrl` only in local development.
- [ ] `algorithms` restricted to what the issuer signs with.
- [ ] Same `revocationStore` data as the issuer if access tokens are revoked.
- [ ] `JwtClientAuthGuard` (not `JwtAuthGuard`) on per-route guards and Nest 11 gateways.
- [ ] `allowGenericTyp` only for third-party issuers, with an `audience` ID tokens cannot match.
