---
"@mik3dev/auth-crypto": patch
"@mik3dev/auth-password": patch
"@mik3dev/nestjs-auth": patch
---

- **Security:** `checkPassword` gives a `breachChecker` of your own the password after NFKC normalization, the form that is hashed. Before, it got the password as typed, so a full-width spelling of a listed password was not found. `hibpBreachChecker` already normalized it.
- **Breaking:** `signJwt` throws `KeyError` for `claims` that are not an object, and for an `issuer`, `audience`, `typ` or `jwtId` that is not a non-empty string (`typ` and `jwtId` can still be left out). Before, most of these gave a token that `verifyJwt` refuses. An `audience` list worked, although the types never allowed it: sign one token per API. An invalid `issuedAt` (a plain `Error` before) and an `expiresIn` that cannot be read or is too large (a `TypeError`, or a token) are now a `KeyError` too. In `@mik3dev/nestjs-auth`, a refresh whose store gives back an invalid `audience` fails with this error, and the refresh token is used up. Before, it returned an access token that no API accepts.
- **Breaking:** the `typ` rule of `verifyJwt` is checked in full: an unknown field such as `allowMising`, an `allowMissing` that is not a boolean, and `values` that are empty or have an empty string are a `KeyError`. Before, a mistyped field was ignored.
- **Breaking:** `importKey` drops the `privateKey` of a key with `status: 'retiring'`, as the key stores already did, and returns a frozen key, `publicJwk` and `warnings` included. A retiring key only verifies: import it as `active` or `next` if it has to sign.
