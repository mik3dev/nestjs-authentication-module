# nestjs-auth

Security-first authentication toolkit for [NestJS](https://nestjs.com): token issuance and validation with agile cryptography, key rotation and JWKS, with password helpers, OTP, passkeys and OAuth on the roadmap.

| Package | Description |
|---|---|
| [`@mik3dev/nestjs-auth`](packages/nestjs-auth) | NestJS module: JWT issuer/client, guards, decorators, JWKS |
| [`@mik3dev/auth-password`](packages/auth-password) | Framework-agnostic password hashing (native argon2id), policy, HIBP, generators |

Status: **alpha** — see the [design spec](docs/specs/2026-12-13-revamp-design.md) for goals, phases and roadmap.

## Development

Requires Node.js 24 (`.nvmrc`) and pnpm.

```bash
pnpm install
pnpm lint && pnpm typecheck && pnpm test
pnpm build && pnpm test:compat
```

## License

[MIT](LICENSE)
