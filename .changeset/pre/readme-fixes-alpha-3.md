---
"@mik3dev/nestjs-auth": patch
---

README fixes: the rotation runbook keeps a retiring key for `accessTokenExpiresIn` plus the largest verifier `clockToleranceSec`, every resource server must expect the issuer's `audience`, and the `MemoryKeyStore` example no longer uses a top-level `await` (CJS-safe).
