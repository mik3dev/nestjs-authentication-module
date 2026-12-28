---
"@mik3dev/auth-crypto": patch
"@mik3dev/nestjs-auth": patch
---

- **Breaking:** while the keys or the `revocationStore` cannot be read, the guards answer `503 Service Unavailable` (`WsException('Service Unavailable')` on socket.io) instead of 401. Requests are still refused. Clients take a 401 as a bad token and log the user out, so an outage became a wave of logins.
- **Breaking:** `verifyJwt` and `RemoteJwks` report keys that cannot be read as the new `KeysUnavailableError`, which is not a `TokenError`. A key store that throws or returns an empty list counts as such. A custom `KeyResolver` has to throw `TokenError` when no key matches; any other error now means that the keys could not be read.
