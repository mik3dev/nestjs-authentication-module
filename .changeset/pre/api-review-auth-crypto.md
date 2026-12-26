---
"@mik3dev/auth-crypto": patch
---

API review before `1.0.0`. Breaking since `1.0.0-alpha.3`: `importKey`, `StaticKeyStore.create`, `MemoryKeyStore.generate`, `RemoteJwks`, `signJwt` and `verifyJwt` reject unknown fields and options with a `KeyError` that names them, and `DEFAULT_ALGORITHM`, `MIN_RSA_MODULUS_LENGTH` and `RECOMMENDED_RSA_MODULUS_LENGTH` are no longer exported.
