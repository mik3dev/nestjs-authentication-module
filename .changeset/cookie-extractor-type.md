---
"@mik3dev/nestjs-auth": patch
---

- **Breaking:** the type `CookieExtractor` is not exported any more, and `fromCookie` returns a `TokenExtractor`. The settings it showed are internal. Nothing changes at runtime.
