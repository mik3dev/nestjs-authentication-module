# Phase 6b: `@mik3dev/auth-envelope` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new zero-dependency package that seals and opens small secrets with AES-256-GCM under a per-message DEK, wrapped by a rotating keyring of KEKs in `aes-kw` or hybrid `xwing` (X25519 + ML-KEM-768) mode.

**Architecture:** `xwing.ts` (X-Wing KEM on native ML-KEM-768, X25519, SHA3/SHAKE), `kek.ts` (option validation, KEK parsing, `generateKek`), `format.ts` (strict `v1` parse/serialize), `envelope.ts` (`createEnvelope`: seal/open/needsRewrap/rewrap). No dependency on other repo packages.

**Tech Stack:** `node:crypto` only (`encapsulate`/`decapsulate`, `id-aes256-wrap`, `aes-256-gcm`, `hkdf`, `sha3-256`, `shake256`), tsdown dual build, Vitest.

**Spec:** `docs/superpowers/specs/2026-12-19-phase6-pqc-envelope-design.md` §5, §6, §7

## Global Constraints

- Branch `feat/phase6b-auth-envelope` from `main` after 6a merges (or from main directly if 6a is still open: no shared files). Never push to main, never `--no-verify`.
- Package `@mik3dev/auth-envelope`, version `1.0.0-alpha.0`, `engines >=24.7.0`, no `dependencies`, same `package.json` shape, scripts, tsconfig, `tsdown.config.mjs` and `vitest.config.ts` (80% thresholds) as `packages/auth-password`. `files`: `dist`.
- Availability message, exact: `@mik3dev/auth-envelope requires Node >= 24.7.0`.
- Open failure, exact and only: `EnvelopeError` with message `envelope open failed`, no `cause`.
- Format: `v1.<mode>.<kid>.<wrapped>.<iv>.<ct>`, base64url no padding, canonical; `mode` ∈ `aes-kw` | `xwing`; kid `[A-Za-z0-9_-]{1,32}`.
- Sizes: KEK `aes-kw` 32 B; X-Wing secret seed 32 B, public 1216 B, KEM ct 1120 B; DEK 32 B; iv 12 B; GCM tag 16 B; wrapped `aes-kw` 40 B, `xwing` 1160 B.
- HKDF for xwing: SHA-256, `salt` empty, `info` = `mik3dev/auth-envelope v1 xwing`, L 32.
- AAD = UTF-8(`v1.<mode>.<kid>.<wrapped>`) `|| 0x00 ||` UTF-8(context).
- context: 1–256 chars, each `0x20`–`0x7e`. Plaintext: 1 B – 65536 B; strings must be well-formed (`isWellFormed`), UTF-8 encoded, no normalization.
- Option rules as `auth-password`: unknown own string/symbol keys rejected (even set to `undefined`), exactly one `current: true`, unique ids, no two KEKs with equal key material; constant messages, never values.
- Never print or commit key material; tests generate keys at runtime except the published KATs.

## Review Focus

1. A sealed value copied from one row to another (same KEK, different context) must not open — test in Task 4 (`wrong context fails`).
2. Truncated / padded / non-canonical base64url fields (e.g. trailing bits set, `=` padding) must fail with the generic error, not throw a different error type — Task 3.
3. Opening with a keyring where the value's kid now names a seal-only (public) KEK fails generically, and `needsRewrap` stays a pure, non-throwing check on garbage input — Task 4.
4. A huge input string to `open` (e.g. 10 MB) is rejected by the length check before any base64 decode — Task 3.
5. Concurrent `seal` calls never reuse an iv/DEK pair (1000 seals → 1000 distinct ivs and wrapped DEKs) — Task 4.

---

### Task 1: Package scaffold + X-Wing KEM

**Files:**
- Create: `packages/auth-envelope/{package.json,tsconfig.json,tsdown.config.mjs,vitest.config.ts,README.md (stub)}`, `src/index.ts`, `src/availability.ts`, `src/xwing.ts`, `src/xwing.spec.ts`, `src/__fixtures__/xwing-vectors.ts`
- Modify: `pnpm-lock.yaml` (via `pnpm install`)

**Interfaces:**
- Produces: `assertAvailable(): void` (throws `Error('@mik3dev/auth-envelope requires Node >= 24.7.0')` when `crypto.encapsulate` or `ml-kem-768` is missing).
- Produces (internal): `xwingKeyPair(seed: Uint8Array /*32*/): { publicKey: Buffer /*1216*/; decap: XWingDecapKey }`, `xwingPublicKey(bytes: Uint8Array /*1216*/): XWingEncapKey`, `xwingEncaps(pk: XWingEncapKey): { sharedSecret: Buffer /*32*/; ciphertext: Buffer /*1120*/ }`, `xwingDecaps(sk: XWingDecapKey, ct: Uint8Array /*1120*/): Buffer /*32*/`. Opaque key types hold Node `KeyObject`s plus `pk_X`.

- [ ] **Step 1: Fixtures:** copy the three test vectors of `draft-connolly-cfrg-xwing-kem-11` Appendix C (seed, pk, ct, ss hex) verbatim from https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt into `xwing-vectors.ts`, with a source comment.
- [ ] **Step 2: Failing tests:** `keygen matches vector N pk` (×3); `decaps matches vector N ss` (×3); `encaps/decaps round trip`; `decaps with a different seed gives a different ss` (ML-KEM implicit rejection, no throw); `rejects seed of 31 bytes`, `public key of 1215 bytes`, `ciphertext of 1119 bytes` (`RangeError`, constant messages).
- [ ] **Step 3: Run** `cd packages/auth-envelope && npx vitest run xwing` — FAIL (module missing).
- [ ] **Step 4: Implement** per spec §5.3: `expanded = SHAKE256(seed, 96)`; ML-KEM-768 private key from PKCS#8 seed-only DER (`30 54 02 01 00 30 0b 06 09 60 86 48 01 65 03 04 04 02 04 42 80 40 || d||z`; verify against Node's own seed-only export of a generated key); X25519 private key from PKCS#8 DER prefix `302e020100300506032b656e04220420 || sk_X`; `pk_M` = raw from SPKI (strip the SPKI header, check 1184 B), `pk_X` raw 32 B; combiner `SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`.
- [ ] **Step 5: Run** — PASS. **Commit** `feat(auth-envelope): scaffold and X-Wing KEM`

### Task 2: KEK keyring options + `generateKek`

**Files:** Create `src/kek.ts`, `src/kek.spec.ts`, `src/errors.ts`

**Interfaces:**
- Consumes: Task 1 (`xwingKeyPair`, `xwingPublicKey`, `assertAvailable`).
- Produces: `type KekInput` exactly as spec §5.1; `parseKeyring(keks: unknown): Keyring` where `Keyring = { current: ParsedKek; byId: ReadonlyMap<string, ParsedKek> }`, `ParsedKek = { id; mode: 'aes-kw'; key: Buffer } | { id; mode: 'xwing'; encap: XWingEncapKey; decap?: XWingDecapKey }`; `generateKek(mode)` (sync) returning base64url strings; `class EnvelopeError extends Error` (fixed message `envelope open failed`, `name = 'EnvelopeError'`).

- [ ] **Step 1: Failing tests:** valid aes-kw / xwing-secret / xwing-public rings; `Uint8Array` and base64url string inputs equivalent; rejects: not an array, empty, zero or two `current`, duplicate id, bad id, unknown mode, unknown key on a KEK (string and symbol, also `undefined`-valued), both `secretKey` and `publicKey`, wrong lengths, non-canonical base64url (`=` padding, non-zero trailing bits, `+`/`/`), equal key material under two ids (aes-kw keys; xwing by public key), `current` set to anything but `true` (e.g. `false`, `1`). Each message constant and value-free (assert message does not contain the key string). `generateKek('xwing')` round-trips through `parseKeyring`; `generateKek('nope')` throws.
- [ ] **Step 2: Run** `npx vitest run kek` — FAIL. **Step 3: Implement.** **Step 4: Run** — PASS. **Step 5: Commit** `feat(auth-envelope): KEK keyring and generateKek`

### Task 3: `v1` format

**Files:** Create `src/format.ts`, `src/format.spec.ts`

**Interfaces:**
- Produces: `serialize(p: SealedParts): string`, `parse(sealed: unknown): SealedParts | undefined` (never throws), `aadFor(p: Pick<SealedParts,'mode'|'kid'|'wrapped'>, context: string): Buffer`, `MAX_SEALED_LENGTH: number`, where `SealedParts = { mode: 'aes-kw' | 'xwing'; kid: string; wrapped: Buffer; iv: Buffer; ct: Buffer }`.

- [ ] **Step 1: Failing tests:** round trip both modes; `parse` returns `undefined` for: non-string, length > `MAX_SEALED_LENGTH` (checked first: pass a 10 MB string), wrong version, 5 or 7 fields, unknown mode, bad kid, non-canonical base64url in any field, wrong `wrapped` length per mode, iv ≠ 12 B, ct < 17 B (1 B plaintext + tag) or > 65536 + 16 B. `aadFor` equals bytes of the first four serialized fields + `0x00` + context.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement** (`MAX_SEALED_LENGTH` = exact length of an xwing value with a 65536 B plaintext and a 32-char kid). **Step 4: Run** — PASS. **Step 5: Commit** `feat(auth-envelope): v1 sealed format`

### Task 4: `createEnvelope` (seal / open / needsRewrap / rewrap) + exports

**Files:** Create `src/envelope.ts`, `src/envelope.spec.ts`; modify `src/index.ts` (exports: `createEnvelope`, `generateKek`, `EnvelopeError`, types `Envelope`, `EnvelopeOptions`, `KekInput`)

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces: `createEnvelope(options: { keks: KekInput[] }): Envelope` with `Envelope` exactly as spec §5.1. `createEnvelope` calls `assertAvailable()` first and rejects unknown option keys.

- [ ] **Step 1: Failing tests:**
  - KAT: AES-256-KW of RFC 3394 §4.6 (KEK `000102…1F`, data `00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F`, expected `28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21`; confirm against the RFC text) through the internal wrap helper.
  - Round trip per mode, string and bytes plaintext, 1 B and 65536 B; 65537 B and empty → `RangeError`; lone surrogate string → `TypeError`; bad context (empty, 257 chars, `\n`, `é`) → `TypeError` on seal and `EnvelopeError` on open.
  - Tamper: flip one byte / swap each of the six fields → `EnvelopeError('envelope open failed')`, `cause` undefined; `wrong context fails`; value sealed under kid A opened by a ring without A fails; seal-only current KEK seals, a ring holding only its public key cannot open it, the secret ring can.
  - Rotation: ring [old, new current] opens old values; `needsRewrap(old) === true`, `needsRewrap(new) === false`, `needsRewrap('garbage') === false` (no throw); `rewrap` returns a value under the current kid that opens, and differs from input even when already current.
  - Uniqueness: 1000 concurrent seals of one plaintext → 1000 distinct ivs and distinct wrapped DEKs.
  - Errors from seal/factory never contain plaintext, context or key strings.
- [ ] **Step 2: Run** `npx vitest run envelope` — FAIL. **Step 3: Implement** seal: random DEK + iv; wrap (`aes-kw`: `createCipheriv('id-aes256-wrap', kek, Buffer.from('A6A6A6A6A6A6A6A6','hex'))`; `xwing`: encaps, HKDF, then AES-KW, `wrapped = kem_ct || kw`); GCM with `aadFor`. open: `parse` → kid lookup (must have decap for xwing) → unwrap → GCM decrypt with tag; every failure path throws the single `EnvelopeError`. Zero the DEK buffer after use.
- [ ] **Step 4: Run** — PASS, coverage >= 80%. **Step 5: Commit** `feat(auth-envelope): createEnvelope seal/open/rewrap`

### Task 5: Floor smoke, CI, docs

**Files:**
- Create: `tests/auth-envelope-floor/{package.json,test.mjs,test.cjs}` (same shape as `tests/auth-password-floor`: ESM + CJS import, round trip per mode, `generateKek`)
- Modify: `.github/workflows/ci.yml` (Node 22: also filter `!@mik3dev/auth-envelope` and `!auth-envelope-floor` with echo steps; add `check:package` for auth-envelope; `runtime-floor` job runs the envelope floor smoke on 24.7.0), root `package.json` `test:compat` if it lists floor dirs, `packages/auth-envelope/README.md`, root `README.md` (package row), `CLAUDE.md` (Envelope package section + `check:package` line), `docs/specs/2026-12-13-revamp-design.md` §3 packages list.

- [ ] **Step 1:** Floor smoke + CI edits. **Step 2:** README: what it is for; `generateKek` snippet (`node -e`); store KEK in a secret manager/env; boot example: `open` a sealed signing key and a sealed pepper, pass plaintext to `AuthenticationModule` / `createPasswordHasher`; contexts convention (`"pepper:p1"`); rotation (`needsRewrap`/`rewrap`); seal-only public KEK use; `fill(0)` advice; X-Wing draft status (individual draft -11, and whether CFRG `draft-irtf-cfrg-hybrid-kems` MLKEM768-X25519 is compatible — check and state, no guess); limits; Node >= 24.7.0.
- [ ] **Step 3: Full verification** (Node 24): `pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm test:compat`, `check:package` for all four packages, `pnpm audit --prod --audit-level high` — all exit 0. Floor: `nvm exec 24.7.0 pnpm --filter auth-envelope-floor test` — PASS.
- [ ] **Step 4: Commit** `feat(auth-envelope): floor smoke, CI and docs`
