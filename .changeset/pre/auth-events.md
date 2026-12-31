---
"@mik3dev/nestjs-auth": patch
---

New issuer option `onAuthEvent`: a listener for `session.issued`, `session.refreshed`, `session.revoked`, `session.all_revoked`, `refresh.reused` and `access_token.revoked`. It is not awaited, cannot fail a login or refresh, and never receives tokens, token hashes or custom claims. `RefreshTokenStore.consume` may return an optional `subject` with `status: 'reused'`, so the event can name the user; existing custom stores keep working.
