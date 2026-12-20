# Phase 6a: ML-DSA-65 signing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** ML-DSA-65 (FIPS 204) becomes an allow-listed signing and (by default) verification algorithm in `auth-crypto`, usable end to end through `nestjs-auth`, without breaking Node 22 for non-ML-DSA users.

**Architecture:** One new entry in the algorithm table drives import, `kid`, JWKS, `RemoteJwks` and `MemoryKeyStore`. JWK member lists gain `pub` / `priv`. A lazy runtime probe gates ML-DSA on Node < 24.7.0 with one constant message. `nestjs-auth` only gains an issuer boot warning (cookie + ML-DSA).

**Tech Stack:** `node:crypto` (`ml-dsa-65` key type), `jose` 6.3 (`ML-DSA-65`, JWK `kty: AKP`), Vitest, NestJS 11/12.

**Spec:** `docs/superpowers/specs/2026-12-19-phase6-pqc-envelope-design.md` §4, §7

## Global Constraints

- Branch `feat/phase6a-ml-dsa` (spec already committed there). Never push to main, never `--no-verify`.
- `auth-crypto` keeps `engines >=22.12.0`; the CI Node 22 leg must stay green (ML-DSA tests `it.runIf(ML_DSA_SUPPORTED)`; the gate test `it.runIf(!ML_DSA_SUPPORTED)`).
- `SIGNING_ALGORITHMS` = `['Ed25519', 'ES256', 'ES384', 'PS256', 'RS256', 'ML-DSA-65']`; `DEFAULT_ALGORITHM` stays `'Ed25519'`. Verification default (client module, `RemoteJwks`, issuer verifier) = whole `SIGNING_ALGORITHMS`, so ML-DSA-65 is accepted by default.
- Gate message, exact: `ML-DSA-65 requires Node >= 24.7.0` (thrown as `KeyError`).
- Cookie warning, exact, issuer only, once per module instance: `ML-DSA-65 access tokens are about 4.5 KB, above the 4096-byte cookie limit; prefer the Authorization header`.
- Errors and logs never contain key material. Keys are generated at runtime in tests; never commit or print them. Don't mock jose.
- Coverage >= 80% per metric.

## Review Focus

1. A JWK with `priv` passed as a resource-server `publicKey`, or served in a remote JWKS, is refused/skipped (would leak or accept private material) — tests in Task 1 and Task 2.
2. A custom `KeyStore` whose `publicJwk` carries `priv` never publishes it through `toPublicJwks` — test in Task 1.
3. Alg confusion: an `ML-DSA-65` header against an Ed25519 key (and the reverse, and `alg: ML-DSA-65` with an Ed25519 key input) is rejected — Task 1/Task 2.
4. Node 22: importing an AKP JWK, `alg: 'ML-DSA-65'` input, or `new MemoryKeyStore({ alg: 'ML-DSA-65' })` fails at boot with the gate message, while Ed25519 still works — Task 1.
5. A JWKS of several ML-DSA keys stays within the 64 KiB `RemoteJwks` cap for a realistic rotation set (3 keys) — Task 2.

---

### Task 1: ML-DSA-65 in the algorithm table, keys, JWKS and key store

**Files:**
- Modify: `packages/auth-crypto/src/algorithms.ts`, `jwk-members.ts`, `keys.ts`, `key-store.ts`, `index.ts` (export `ML_DSA_SUPPORTED` only if tests in other packages need it; otherwise keep internal)
- Create: `packages/auth-crypto/src/ml-dsa.ts` (probe + gate)
- Test: `packages/auth-crypto/src/keys.spec.ts`, `jwks.spec.ts`, `key-store.spec.ts`, `jwt.spec.ts`, `__fixtures__/keys.ts` (add an ML-DSA-65 generator)

**Interfaces:**
- Produces: `SigningAlgorithm` includes `'ML-DSA-65'`; `ALGORITHM_SPECS['ML-DSA-65'] = { keyType: 'ml-dsa-65' }`; `AlgorithmSpec.keyType` union gains `'ml-dsa-65'`; `inferAlgorithm('ml-dsa-65', undefined) === 'ML-DSA-65'`.
- Produces: `ml-dsa.ts` exports `ML_DSA_SUPPORTED: boolean` (lazy, cached probe: `generateKeyPairSync('ml-dsa-65')` in try/catch) and `assertMlDsaSupported(): void` (throws `KeyError('ML-DSA-65 requires Node >= 24.7.0')`).
- Produces: `PUBLIC_MEMBERS` gains `'pub'` and `'alg'` (Node exports `alg` on AKP JWKs; the RFC 7638 AKP thumbprint uses `alg`, `kty`, `pub`); `PRIVATE_MEMBERS` gains `'priv'`.

- [ ] **Step 1: Write failing tests** (`it.runIf(ML_DSA_SUPPORTED)` unless noted)
  - `keys.spec`: `imports an ML-DSA-65 private PEM and infers alg` (alg `ML-DSA-65`, `publicJwk.kty === 'AKP'`, has `pub`, no `priv`); `imports an AKP public JWK`; `kid is the RFC 7638 thumbprint` (equals `calculateJwkThumbprint({ kty, alg, pub })`); `refuses a publicKey JWK carrying priv` (message `publicKey must be a public key; it contains private key material`); `rejects alg ML-DSA-65 with an Ed25519 key` and `alg Ed25519 with an ML-DSA key` (`key does not match alg ...`).
  - `jwks.spec`: `toPublicJwks drops priv from a custom store's publicJwk` (output keys have exactly `kty, alg, pub, kid, use`).
  - `key-store.spec`: `MemoryKeyStore with alg ML-DSA-65 rotates and signs` (new active key alg `ML-DSA-65`).
  - `jwt.spec`: `signs and verifies an ML-DSA-65 token` (header `alg: 'ML-DSA-65'`, `typ: 'at+jwt'`); `rejects an ML-DSA-65 token against an Ed25519 key`.
  - Gate (`it.runIf(!ML_DSA_SUPPORTED)`): `importKey of an AKP JWK throws the gate message`, `importKey({ alg: 'ML-DSA-65', ... }) throws the gate message`, `MemoryKeyStore ML-DSA-65 throws the gate message`.
- [ ] **Step 2: Run** `cd packages/auth-crypto && npx vitest run` — Expected: new tests FAIL (alg not allowed / key type not supported).
- [ ] **Step 3: Implement.** Table entries as above. In `keys.ts` call `assertMlDsaSupported()` when `input.alg === 'ML-DSA-65'` or the JWK input has `kty === 'AKP'`, before `parseKey` (so Node 22 gets the gate message, not `not a valid PEM or JWK key`). `key-store.ts`: `generateSigningKey` handles `keyType === 'ml-dsa-65'` (`generateKeyPair('ml-dsa-65', encoding)`) after `assertMlDsaSupported()`. No RSA-size check for ML-DSA.
- [ ] **Step 4: Run** `npx vitest run` in `packages/auth-crypto` on Node 24 — PASS; then `nvm exec 22.12.0 npx vitest run` — PASS (ML-DSA tests skipped, gate tests run).
- [ ] **Step 5: Commit** `feat(auth-crypto): ML-DSA-65 signing algorithm`

### Task 2: RemoteJwks accepts ML-DSA-65

**Files:**
- Modify: `packages/auth-crypto/src/remote-jwks.ts` (only if a test shows it needed; the filter is generic)
- Test: `packages/auth-crypto/src/remote-jwks.spec.ts`

**Interfaces:**
- Consumes: Task 1 (`importKey` of AKP JWKs, `PRIVATE_MEMBERS` with `priv`).

- [ ] **Step 1: Write failing/pinning tests** (`it.runIf(ML_DSA_SUPPORTED)`): `verifies an ML-DSA-65 token from a fetched JWKS`; `skips a JWKS entry carrying priv`; `skips an AKP key whose alg is not in algorithms` (client `algorithms: ['Ed25519']`); `rejects a token whose header alg ML-DSA-65 maps to an Ed25519 kid` (cause `AlgorithmMismatch`); `a 3-key ML-DSA-65 JWKS fits under the 64 KiB cap`. Gate (`it.runIf(!ML_DSA_SUPPORTED)`): `an ML-DSA key in the JWKS is skipped, Ed25519 keys still verify`.
- [ ] **Step 2: Run** `npx vitest run remote-jwks` — Expected: the ones relying on unimplemented behavior FAIL (if all pass, they pin behavior; note it in the report).
- [ ] **Step 3: Implement** only what the tests require.
- [ ] **Step 4: Run** on Node 24 and `nvm exec 22.12.0` — PASS.
- [ ] **Step 5: Commit** `test(auth-crypto): RemoteJwks with ML-DSA-65 keys`

### Task 3: nestjs-auth — cookie warning, integration test, docs

**Files:**
- Modify: `packages/nestjs-auth/src/single-registration.ts` (add `warnMlDsaCookie`, next to `warnCookieWithoutOrigins`), `authentication.module.ts` (call it in the same hook), `README.md` files (root, `packages/auth-crypto`, `packages/nestjs-auth`), `CLAUDE.md` (algorithm allow-list line).
- Test: `packages/nestjs-auth/src/single-registration.spec.ts` (or the module spec that covers `warnCookieWithoutOrigins`), `auth.integration.spec.ts`

**Interfaces:**
- Consumes: Task 1 (`ManagedKey.alg`, `isCookieExtractor` from `verification/extractors`).
- Produces: `warnMlDsaCookie(owner: object, extractors: readonly TokenExtractor[] | undefined, signingAlgs: readonly SigningAlgorithm[], logger: Logger): void` — warns once per owner when any extractor `isCookieExtractor` and any configured issuer key (any status) has alg `ML-DSA-65`.

- [ ] **Step 1: Write failing tests:** `warns once when the issuer has an ML-DSA-65 key and a cookie extractor` (exact message from Global Constraints); `does not warn with bearer only`; `does not warn for the client module`. Integration (`it.runIf(ML_DSA_SUPPORTED)`): `issuer signs ML-DSA-65 and a client validates it over the live JWKS` (client with default `algorithms`), `client with algorithms ['Ed25519'] rejects the ML-DSA token (401)`.
- [ ] **Step 2: Run** `cd packages/nestjs-auth && npx vitest run` — Expected: FAIL (no warning).
- [ ] **Step 3: Implement** `warnMlDsaCookie` and wire it in `AuthenticationModule` only.
- [ ] **Step 4: Docs:** README sections "Post-quantum signing (ML-DSA-65)": opt-in on the issuer (`alg: 'ML-DSA-65'` key or `MemoryKeyStore({ alg })`), Node >= 24.7 on issuer and every client before rotating, ~4.5 KB tokens (header, not cookies), migration via `StaticKeyStore` (`next` ML-DSA key published before it signs). CLAUDE.md allow-list line gains `ML-DSA-65` (and the Node 24.7 gate).
- [ ] **Step 5: Full verification** (Node 24): `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat` and `check:package` for the three packages — all exit 0. Node 22.12.0: `pnpm -r --filter "./packages/*" --filter "!@mik3dev/auth-password" test` — PASS.
- [ ] **Step 6: Commit** `feat(nestjs-auth): ML-DSA-65 cookie warning, integration test, docs`
