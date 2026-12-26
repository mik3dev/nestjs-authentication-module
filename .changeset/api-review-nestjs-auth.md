---
"@mik3dev/nestjs-auth": patch
---

API review before `1.0.0`. Breaking since `1.0.0-alpha.3`:

- Unknown options fail boot instead of being ignored, in both modules, next to `useFactory` in every `registerAsync`, and in `fromCookie`. The error names the option. `issueSession` does the same when it is called.
- `issueSession` drops `sid`, `client_id` and `cnf` from `claims`: they are reserved for later versions.
- `JwtPayload.sub` and `JwtPayload.exp` are required in the types, as they always were in the tokens. `revokeAccessToken` still takes a partial payload.
- `IS_PUBLIC_KEY`, `ROLES_KEY`, `SCOPES_KEY`, `AMR_KEY` and the type `AuthModuleKind` are no longer exported.
- `PasswordModule` asks for passwords of at least 15 characters by default (see `@mik3dev/auth-password`).
