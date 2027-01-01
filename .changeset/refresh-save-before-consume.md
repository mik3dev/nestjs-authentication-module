---
"@mik3dev/nestjs-auth": patch
---

- `refreshSession` stores the new refresh token before it uses up the old one. Before, it was the other way round: when the store failed in between, the client had no new token, its retry looked like a replay, and the user had to sign in again. Now the retry with the same token works. A used token that comes back still ends the session, and of several refreshes at once still only one succeeds.

  If you have a `RefreshTokenStore` of your own, check that `save` and `consume` leave the other tokens of the family alone: for a moment the old and the new one are both valid. A store with one record per token, like the Postgres one of the example, needs no change. A store that allows only one valid token per session has to change, or its users will be signed out when they refresh: for example one that keeps a single row per session, or whose `consume` retires the other tokens.

  A refresh that fails halfway can leave a record whose token nobody has. It expires like any other. An answer that gets lost after the old token was used up still ends the session.
