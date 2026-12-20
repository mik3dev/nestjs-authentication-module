# Phase 6 design: ML-DSA-65 signing + `@mik3dev/auth-envelope`

- **Date:** 2026-12-19
- **Status:** Draft (pending approval)
- **Parent:** `docs/specs/2026-12-13-revamp-design.md` §4.1, §4.3, §9 item 6
- **Delivery:** two PRs. **6a** ML-DSA-65 in `auth-crypto` (+ the small `nestjs-auth` touch). **6b** new package `@mik3dev/auth-envelope`. One plan per PR.

## 1. Intent

The library is a security-first portfolio piece. Phase 6 adds the post-quantum half of the story:

- **6a:** tokens can be signed with ML-DSA-65 (FIPS 204), opt-in. Ed25519 stays the default.
- **6b:** secrets at rest (signing private keys, peppers, later TOTP secrets) can be stored encrypted, with a hybrid post-quantum key wrap that mitigates harvest-now-decrypt-later.

Both use only native `node:crypto` (Node >= 24.7.0 ships ML-KEM-768, ML-DSA-65, X25519, SHA3, SHAKE256 and AES key wrap, OpenSSL 3.5). Verified on 24.7.0 and 24.24.0; absent on 22.12.0.

## 2. Decisions taken with the user

- **Primitive only (A).** `auth-envelope` exposes `seal` / `open`. The app opens secrets at boot and passes plaintext to `AuthenticationModule` keys and `createPasswordHasher({ peppers })`, which do not change. Convenience wiring (modules accepting sealed values + a KEK) is phase 7, built on this primitive.
- **New package** `@mik3dev/auth-envelope`: no runtime dependencies, `engines >=24.7.0`, same pattern as `auth-password` (CI skip on Node 22, floor smoke on 24.7.0). It depends on no other package of the repo.
- **ML-DSA-65 lives in `auth-crypto`** (signing is its job), with a runtime gate so the package keeps its `>=22.12.0` floor.

## 3. Goals, non-goals, anti-goals

Goals:
- ML-DSA-65 keys work end to end: import (PEM / JWK `kty: AKP`), sign, verify, `kid` thumbprint, JWKS publish, `RemoteJwks` consume, `MemoryKeyStore` rotation.
- `seal(plaintext, context)` / `open(sealed, context)` with two KEK modes: `aes-kw` and `xwing` (hybrid X25519 + ML-KEM-768).
- KEK rotation: several KEKs, one `current`; old ones still open; `needsRewrap` tells the app when to re-seal.
- Seal-only use: an `xwing` KEK given only its public key can seal but not open (a CI job or admin laptop seals; only the server opens).

Non-goals:
- KMS adapters (AWS/GCP/Vault) — roadmap.
- Streaming or large data (files, DB columns at volume). Secrets only.
- JWE / COSE compatible output.
- ML-KEM-only (non-hybrid) mode, ML-DSA-44/87, SLH-DSA, composite PQ/T signatures.
- A CLI. README shows `node -e` snippets for generating KEKs and sealing.
- Integration into modules / password hasher (phase 7).

Anti-goals (a failure even if it works):
- A home-made KEM combiner or AEAD composition beyond what this doc pins.
- `open` revealing *why* it failed (unknown kid vs. bad tag vs. wrong context): one generic error.
- Key material, plaintext, context or sealed values in errors or logs.
- Breaking Node 22 for `auth-crypto` users who never touch ML-DSA.

## 4. 6a: ML-DSA-65 in `auth-crypto`

- Add `'ML-DSA-65'` to `SIGNING_ALGORITHMS` (allow-list; never the default *signing* alg). **Verification accepts it by default** (decided with the user): it is in `SIGNING_ALGORITHMS`, which stays the default `algorithms` for the client module, `RemoteJwks` and the issuer's verifier. Safe because keys are alg-bound and only the issuer's JWKS can introduce an ML-DSA key; it avoids outages from a client missing an opt-in before the issuer rotates. Cost: a client on Node < 24.7 skips ML-DSA keys in a remote JWKS and answers 401 (README note: clients must run Node >= 24.7 before the issuer rotates to ML-DSA-65). Making it opt-in later would be breaking. `ALGORITHM_SPECS['ML-DSA-65'] = { keyType: 'ml-dsa-65' }`; `inferAlgorithm('ml-dsa-65') === 'ML-DSA-65'`. JOSE identifier as used by `jose` 6.3 (`ML-DSA-65`, JWK `kty: AKP`, members `alg`, `pub`, private `priv`).
- `jwk-members.ts`: `pub` joins `PUBLIC_MEMBERS` (plus `alg` where the AKP thumbprint needs it); **`priv` joins `PRIVATE_MEMBERS`**. This is security-critical: otherwise `toPublicJwks` could publish, and `RemoteJwks` / `importKey` public paths could accept, private ML-DSA material.
- `kid` default = RFC 7638 thumbprint over the AKP required members (`alg`, `kty`, `pub`) as `jose.calculateJwkThumbprint` computes it.
- **Runtime gate:** on a Node without ML-DSA, importing or generating an ML-DSA-65 key fails at boot with `ML-DSA-65 requires Node >= 24.7.0`. Nothing else changes on Node 22. Tests touching ML-DSA run only where supported (`it.runIf`), and CI's Node 22 leg still passes.
- `RemoteJwks`: accepts AKP keys with `alg: ML-DSA-65` under the same rules (`kid` required, `use` sig, `key_ops` verify, no private members). The 64 KiB JWKS cap still holds (an ML-DSA-65 public JWK is ~2.6 KB).
- `MemoryKeyStore.rotate()` can generate ML-DSA-65 keys when its alg is ML-DSA-65.
- `nestjs-auth`: algorithm lists/validation accept ML-DSA-65; a boot **warn** when a cookie extractor is configured and the signing alg is ML-DSA-65 (token ~4.5 KB, above the 4096-byte cookie limit). Message is constant, no key data.
- Tests: sign/verify round trip, thumbprint stable, JWKS output has no `priv`, RemoteJwks drops a JWK carrying `priv`, alg confusion (ML-DSA token vs. Ed25519 key and vice versa rejected), integration spec issuer+client over live JWKS with ML-DSA-65, compat apps unchanged.

## 5. 6b: `@mik3dev/auth-envelope`

### 5.1 API (exports)

```ts
type KekInput =
  | { id: string; mode: 'aes-kw'; key: Uint8Array | string; current?: true }   // 32 bytes; string = base64url
  | { id: string; mode: 'xwing'; secretKey: Uint8Array | string; current?: true } // 32-byte X-Wing seed
  | { id: string; mode: 'xwing'; publicKey: Uint8Array | string; current?: true }; // 1216 bytes, seal-only

createEnvelope(options: { keks: KekInput[] }): Envelope;

interface Envelope {
  seal(plaintext: Uint8Array | string, context: string): Promise<string>;
  open(sealed: string, context: string): Promise<Buffer>;
  needsRewrap(sealed: string): boolean;        // kid is not the current KEK's (false for malformed: open will fail)
  rewrap(sealed: string, context: string): Promise<string>; // open + seal with current
}

generateKek(mode: 'aes-kw'): { key: string };                         // base64url
generateKek(mode: 'xwing'): { secretKey: string; publicKey: string }; // base64url
class EnvelopeError extends Error {}  // message 'envelope open failed' for every open failure
```

- Exactly one KEK has `current: true`; ids `[A-Za-z0-9_-]{1,32}`, unique; unknown option keys (own string and symbol keys) rejected — same rules and constant messages as `auth-password`.
- `seal` with a seal-only current KEK works; `open` of a value whose kid maps to a seal-only KEK fails (generic error).
- `context`: required, 1–256 chars, printable ASCII (`0x20`–`0x7e`). Not stored in the output; the caller must give the same context to `open`. Convention in README: `"<purpose>:<id>"`, e.g. `"pepper:p1"`, `"signing-key:2026-12"`.
- Plaintext: 1 B – 64 KiB. Strings are UTF-8 encoded (no normalization).
- `open` returns a `Buffer` the caller may `fill(0)` after use (README says so; no promise that copies do not exist).

### 5.2 Format (`v1`)

`v1.<mode>.<kid>.<wrapped>.<iv>.<ct>` — six `.`-separated fields, base64url without padding, canonical (re-encode and compare; reject otherwise). Max total length bounded (64 KiB plaintext + overhead) and checked before decoding.

- `mode`: `aes-kw` | `xwing`.
- `wrapped`:
  - `aes-kw`: `AES-256-KW(KEK, DEK)` (RFC 3394, `id-aes256-wrap`), 40 bytes.
  - `xwing`: `kem_ct (1120 bytes) || AES-256-KW(WK, DEK) (40 bytes)`, where `(ss, kem_ct) = XWing.Encaps(pk)` and `WK = HKDF-SHA256(ikm = ss, salt = empty, info = "mik3dev/auth-envelope v1 xwing", L = 32)`.
- `DEK`: 32 random bytes, fresh per `seal` (so GCM nonce reuse under one key cannot happen).
- `iv`: 12 random bytes. `ct`: `AES-256-GCM(DEK, iv, plaintext, aad)` ciphertext with the 16-byte tag appended.
- `aad` = UTF-8 of `v1.<mode>.<kid>.<wrapped>` (the first four fields exactly as serialized) `|| 0x00 ||` UTF-8 of `context`. Binds mode, kid, wrapped key and purpose: swapping any field, or opening with another context, fails the tag.

### 5.3 X-Wing

Per `draft-connolly-cfrg-xwing-kem-11` (individual draft, not adopted; chosen because it is the reference hybrid construction with test vectors; the CFRG hybrid-KEM work is believed to define a compatible MLKEM768-X25519 — the builder verifies and notes it in the README, not a blocker):

- Secret key: 32-byte seed. `expanded = SHAKE256(seed, 96 bytes)`; ML-KEM-768 keypair from `d = expanded[0:32]`, `z = expanded[32:64]` (Node: PKCS#8 seed-only form, verified deterministic); `sk_X = expanded[64:96]` (Node: X25519 PKCS#8 DER from raw).
- Public key `pk_M (1184) || pk_X (32)` = 1216 bytes. Ciphertext `ct_M (1088) || ct_X (32)` = 1120 bytes.
- `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`.
- Encaps uses `crypto.encapsulate` (ML-KEM) + an ephemeral X25519 key; Decaps `crypto.decapsulate` + X25519 ECDH.
- KAT: the draft's Appendix C vectors pin keygen (seed → pk) and decaps (seed, ct → ss). Node's encapsulate is not derandomizable, so encaps is tested by round trip only.
- `crypto.argon2`-style availability check: `createEnvelope` throws `@mik3dev/auth-envelope requires Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM)` when `encapsulate` / `ml-kem-768` are missing.

### 5.4 Errors and hygiene

- Every `open` failure (malformed, non-canonical, unknown mode, unknown kid, seal-only kid, unwrap failure, tag failure, wrong context) → `EnvelopeError('envelope open failed')`, no `cause` carrying details.
- `seal` input errors are `TypeError` / `RangeError` with constant messages (no values). Factory option errors (`createEnvelope`, `generateKek` with an unknown mode) are `Error('invalid envelope options')`.
- AES-KW unwrap integrity check and GCM tag are the only comparisons; no secret comparison in JS.

## 6. Testing

- 80% coverage thresholds, like the other packages.
- 6b: KATs (RFC 3394 §4.6 256-bit KEK/256-bit data vector; X-Wing Appendix C), round trips per mode, tamper each field (one test per field), wrong context, rotation (`needsRewrap`, `rewrap`, old KEK still opens), seal-only KEK, option validation, size limits, availability gate.
- `tests/auth-envelope-floor` ESM + CJS smoke on Node 24.7.0 in the `runtime-floor` CI job and `pnpm test:compat`; Node 22 matrix skips the package (same mechanism as auth-password).
- `check:package` for the new package.

## 7. Builder's calls (settled from the builder check, same as `auth-password`)

- A plaintext string with lone surrogates is rejected (`isWellFormed`), it would encode as U+FFFD.
- base64url KEK strings are parsed strictly (canonical, exact length).
- `rewrap` of a value already under the current KEK re-seals with a fresh DEK.
- Two KEKs with the same key material are rejected at construction.
- The ML-DSA cookie warning is issuer-only.
- Mixed Ed25519 + ML-DSA migration goes through `StaticKeyStore` (already multi-alg); `MemoryKeyStore` stays single-alg.

## 8. Left to the builder

- File layout inside `packages/auth-envelope/src`.
- Exact max sealed length constant.
- README wording, including the boot-time "open then pass to the module" example for a signing key and a pepper, and how to store the KEK (env / secret manager), plus the X-Wing draft status note.
- Whether `generateKek` is sync (it can be).

## 9. Approaches considered

- **Primitive vs. integration:** primitive now (chosen) vs. modules accepting sealed values. Integration later costs nothing; the reverse would break the API.
- **Package placement:** new zero-dep package (chosen) vs. inside `auth-crypto` with a runtime gate (half the API dead on Node 22) vs. raising `auth-crypto`'s floor to 24.7 (breaks Node 22 for the whole token stack).
- **Hybrid KEM:** X-Wing (chosen, vectors, published analysis) vs. own X25519+ML-KEM combiner (unreviewed crypto) vs. HPKE/JWE (more format, no native HPKE in Node).
