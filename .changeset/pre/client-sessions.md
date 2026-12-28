---
"@mik3dev/nestjs-auth": patch
---

- `issueSession` takes `clientId` (claim `client_id`), `audience` (claim `aud`, default the module's) and `loginId` (claim `sid`). They are kept with the session and repeated on every refresh.
- `refreshSession(token, { clientId })` and `revokeSession(token, { clientId })` check who presents the token. A session issued with a `clientId` needs the same one on every refresh. A mismatch is a 401 that does not use the token up and leaves the session alive.
- New `issueAccessToken(subject, options?)`: one access token without a session, for `client_credentials` or an app with refresh turned off.
- `Session` also returns `sessionId`, `jti`, `exp` and `scope`.
- **Breaking:** a custom `RefreshTokenStore` has to add `find()`, return `clientId` with `status: 'reused'`, and keep the new `clientId`, `audience` and `loginId` of the session. Without `find()` the app does not boot. Upgrade every issuer instance before you use the new options: an older one ignores them on refresh.
- **Breaking:** a reserved name in `claims` throws instead of being dropped, with the name of the option that sets it.
