---
"@mik3dev/auth-crypto": patch
"@mik3dev/nestjs-auth": patch
---

- **Breaking:** `verifyJwt` needs `typ`, the kind of token it accepts: `{ values: ['at+jwt'] }` for access tokens, `{ values: ['JWT'] }` for ID tokens, or `'any'` for no check. Before, leaving it out skipped the check, so an ID token passed for an access token when both had the same issuer and audience. TypeScript points at each call, and a call without it throws `KeyError`. The guards of `@mik3dev/nestjs-auth` always checked it.
- **Breaking:** `KeyStore` has no optional `rotate` any more, since the library never called it. `MemoryKeyStore.rotate()` stays, and a store of your own can keep its method: type the variable as the class, not as `KeyStore`.
- `assertDistinctKeys` is marked as internal and not covered by semver.
