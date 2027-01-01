# Security policy

## Supported versions

Only the latest `1.x` release (npm tag `latest`) of the four packages receives security fixes. The four packages are versioned together.

| Version | Supported |
|---|---|
| latest `1.x` | yes |
| older `1.x` versions and the `1.0.0` alphas | no: upgrade to the latest |
| `nestjs-authentication-module` (pre-revamp, legacy package) | no: unmaintained and insecure, use `@mik3dev/nestjs-auth` |

## Reporting a vulnerability

Do not open a public issue for a vulnerability.

Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/mik3dev/nestjs-authentication-module/security/advisories/new).

Please include:

- the affected package(s) and version(s);
- a description of the impact and a minimal reproduction (code, request or token shape);
- the Node.js and NestJS versions, and whether the issue is ESM or CJS specific;
- any suggested fix.

Do not include real secrets, production tokens or key material; use keys generated for the report.

## What to expect

This is a volunteer-maintained project, so responses are best effort. The maintainer aims to acknowledge a report within a few days, to keep you updated while it is triaged, and to credit you in the advisory if you wish. No fixed fix time is promised. Please allow time for a fix before any public disclosure.

## Scope

In scope: the four published packages `@mik3dev/auth-crypto`, `@mik3dev/auth-password`, `@mik3dev/auth-envelope` and `@mik3dev/nestjs-auth` (including its `/envelope` and `/password` subpaths).

Lower priority: `examples/` is demo code and is not published. Issues there are welcome, but they are handled after the packages.

Out of scope: vulnerabilities in your own application code or deployment, in third-party dependencies (report those upstream), and behavior the package READMEs document as a non-goal.

## Security properties and non-goals

The documented properties and limits are in the package READMEs:

- [`@mik3dev/auth-crypto`](https://github.com/mik3dev/nestjs-authentication-module/blob/main/packages/auth-crypto/README.md)
- [`@mik3dev/nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module/blob/main/packages/nestjs-auth/README.md)
- [`@mik3dev/auth-password`](https://github.com/mik3dev/nestjs-authentication-module/blob/main/packages/auth-password/README.md)
- [`@mik3dev/auth-envelope`](https://github.com/mik3dev/nestjs-authentication-module/blob/main/packages/auth-envelope/README.md)
