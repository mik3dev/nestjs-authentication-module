---
"@mik3dev/nestjs-auth": patch
---

New issuer option `jwksRoute` (default `true`): `false` removes `GET /.well-known/jwks.json`. With `registerAsync`, set it next to `useFactory`. `toPublicJwks` is now exported, so an app can serve the keys from its own controller.
