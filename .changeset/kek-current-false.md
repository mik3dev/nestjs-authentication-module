---
"@mik3dev/auth-envelope": patch
---

- `createEnvelope` accepts `current: false` on a KEK, with the same meaning as leaving it out. Before, it was `invalid envelope options`.
