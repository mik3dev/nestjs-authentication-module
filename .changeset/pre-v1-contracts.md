---
"@mik3dev/auth-crypto": patch
"@mik3dev/auth-password": patch
"@mik3dev/nestjs-auth": patch
---

- **Security:** `checkPassword` gives a `breachChecker` of your own the password after NFKC normalization, the form that is hashed. Before, it got the password as typed, so a full-width spelling of a listed password was not found. If you compare with a list of your own, normalize its entries with NFKC too. `hibpBreachChecker` already did this.
- **Breaking:** `signJwt` throws `KeyError` for `claims` that are not an object, for a `sub` in them that is not a non-empty string or an `nbf` that is not a number, and for an `issuer`, `audience`, `typ` or `jwtId` that is not a non-empty string. `sub`, `nbf`, `typ` and `jwtId` can still be left out. `verifyJwt` already refused most of these tokens. Three values did work and no longer do: a list as `audience`, which the types never allowed (sign one token per API), `typ: null` and `jwtId: ''` (leave them out).
- **Breaking:** `signJwt` reports every bad `issuedAt` or `expiresIn` as a `KeyError`. Before, some were a plain `Error` or a `TypeError`, and a lifetime too large to be a safe integer was signed.
- **Breaking:** the `typ` rule of `verifyJwt` is checked in full: an unknown field such as `allowMising`, an `allowMissing` that is not a boolean, and `values` that are empty or have an empty string are a `KeyError`. Before, a mistyped field was ignored.
- **Breaking:** `importKey` drops the `privateKey` of a key with `status: 'retiring'`, as the key stores already did, and returns a frozen key, `publicJwk` and `warnings` included. A retiring key only verifies: import a key that has to sign as `active`.
- `refreshSession` throws an error when the store gives back a session with an invalid `subject` or `audience`, before it uses the refresh token up. The usual cause is a store of your own that does not keep `session` whole.
