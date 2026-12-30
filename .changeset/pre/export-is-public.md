---
"@mik3dev/nestjs-auth": patch
---

- New export `isPublic(reflector, context)`: tells a global guard of your own (`globalGuard: false`) which routes are open, with the same answer as the library's global guard. It replaces reading `IS_PUBLIC_KEY`, which is no longer exported.
