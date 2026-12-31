---
"@mik3dev/nestjs-auth": patch
---

- **Security:** with `moduleIdGeneratorAlgorithm: 'deep-hash'`, a second registration of `AuthenticationModule`, `AuthenticationClientModule`, `EnvelopeModule` or `PasswordModule` that looked like the first one was dropped in silence, and only one configuration was used. It now fails boot, as with the default algorithm.
- **Breaking:** an app that used `deep-hash` and called `register` / `registerAsync` of one of these modules twice now fails to start. Register each module once (they are global), or import the same returned object in both places.
- **Security:** when the key store returns no verification keys, `/.well-known/jwks.json` answers 500 with `no-store` instead of a cacheable empty set.
- **Security:** the JWKS route sends `Cache-Control: public, max-age=300` only once it has the keys, so an error or timeout of a global interceptor before that is no longer sent as cacheable. A response that an interceptor answers without running the handler no longer has this header. If an interceptor sets its own `Cache-Control` on this route, set it after `next.handle()`; the route now overwrites one set before.
- **Breaking:** the JWKS route ignores API versioning: with URI versioning and a `defaultVersion` it stays at `/.well-known/jwks.json` instead of moving to `/v1/.well-known/jwks.json`. Point verifiers at the unversioned path. If your app serves `/.well-known/jwks.json` itself, in any version, set `jwksRoute: false`: the two routes would collide.
