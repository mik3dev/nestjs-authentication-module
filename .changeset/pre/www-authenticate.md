---
"@mik3dev/nestjs-auth": patch
---

- The guards' 401 carries `WWW-Authenticate` over HTTP, as RFC 6750 requires: `Bearer realm="api"` when the request brought no token, with `error="invalid_token"` when it was refused. A header that the app has already set is kept.
- The JWKS route answers a key-store failure with `Cache-Control: no-store`. Before, the 500 was marked as cacheable for 5 minutes.
- `PasswordService.policy` has the `minLength` and `maxLength` in force, defaults included.
- Docs: the login example stored the upgraded password hash without checking that the stored one was still the hash it had verified. **If you copied it and your app can change passwords, update it**: a change that landed during a login could be undone, and the old password would work again.
