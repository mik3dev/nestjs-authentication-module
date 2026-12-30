---
"@mik3dev/nestjs-auth": patch
---

- **Security:** a used refresh token that comes back after its own expiry is now treated as reuse, and the session is revoked. Before, it was a plain 401: when a thief had refreshed first and the real app came back late, nobody noticed and the thief kept the session.
- **Breaking:** a custom `RefreshTokenStore` has to answer `reused` for a used token while any token of its family has not expired, and must prune a family only as a whole. TypeScript does not point at it: run the updated contract tests of the example app, and check by hand any pruning job or per-token TTL (such as a Redis key that expires with its token), which they cannot see. If you copied the Postgres store of the example, update its `find` and `consume` and the pruning statement in `schema.sql`.
- Used tokens are kept until the session ends, one small record per refresh. Set `sessionMaxAge` to bound it.
- `revokeSession` with a used and expired token ends the session, instead of doing nothing.
