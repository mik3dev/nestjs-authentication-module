---
"@mik3dev/nestjs-auth": patch
---

- New `CsrfGuard`: the CSRF origin check of the cookie extractor, for routes that work with a cookie of your own, such as a login form or a console with browser sessions.
- **Security:** an access token in a cookie on a GraphQL-over-WebSocket request (`graphql-ws`) now always gets the CSRF origin check. The handshake is a `GET`, so mutations passed without it before. List the origin of your front end in `allowedOrigins`.
- `fromCookie` reads `allowedOrigins` and `csrf` only from the options object itself, never from its prototype.
