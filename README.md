# nestjs-auth

Security-first authentication toolkit for [NestJS](https://nestjs.com): token issuance and validation with agile cryptography, key rotation and JWKS, with password helpers, OTP, passkeys and OAuth on the roadmap.

| Package | Description |
|---|---|
| [`@mik3dev/nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/nestjs-auth) | NestJS module: JWT issuer/client, guards, decorators, JWKS; `EnvelopeModule` (`/envelope`) and `PasswordModule` (`/password`) subpaths over the two packages below (optional peers) |
| [`@mik3dev/auth-password`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-password) | Framework-agnostic password hashing (native argon2id), policy, HIBP, generators |
| [`@mik3dev/auth-envelope`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-envelope) | Framework-agnostic envelope encryption (AES-256-GCM, AES-KW or post-quantum X-Wing KEK) for secrets at rest |

Post-quantum: ML-DSA-65 access-token signing is opt-in (Node >= 24.7); see [`@mik3dev/nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/nestjs-auth#post-quantum-signing-ml-dsa-65).

Runnable example apps (issuer, resource server, end-to-end suite, optional Postgres): [`examples/`](https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples).

Status: **alpha** — see the [design spec](https://github.com/mik3dev/nestjs-authentication-module/blob/main/docs/specs/2026-12-13-revamp-design.md) for goals, phases and roadmap.

## Development

Requires Node.js 24 (`.nvmrc`) and pnpm.

```bash
pnpm install
pnpm lint && pnpm typecheck && pnpm test
pnpm test:scripts
pnpm build && pnpm test:compat
```

## License

[MIT](https://github.com/mik3dev/nestjs-authentication-module/blob/main/LICENSE)
