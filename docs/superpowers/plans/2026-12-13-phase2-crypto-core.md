# Phase 2 — Crypto core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move signing and verification to `jose` in a new framework-agnostic `@mik3dev/auth-crypto` package. The package adds an algorithm allow-list (Ed25519 by default), a `KeyStore` with thumbprint kids and zero-downtime rotation, and JWKS. `@mik3dev/nestjs-auth` drops Passport for native guards.

**Architecture:** `auth-crypto` owns everything cryptographic:
- key import and validation
- key stores
- JWT sign and verify
- JWKS output
- the remote JWKS resolver

`nestjs-auth` becomes a thin Nest layer. Its modules build a `KeyStore` (issuer) or a key resolver (client) from options. Three verifiers are registered under distinct DI tokens and are used by three native `CanActivate` guards. Because they are no longer Passport strategies, the `'jwt'` name collision disappears.

**Tech Stack:** jose 6.3.x (ESM-only; loaded from CJS via `require(esm)`, Node ≥ 22.12), `node:crypto` KeyObject, NestJS 11/12, Vitest + unplugin-swc, tsdown.

**Spec:** `docs/specs/2026-12-13-revamp-design.md` (§4.1, §4.2, §6.1, §6.4, §9 phase 2, §11).

**User decisions (2026-12-13):**
- Native guards on jose; Passport is removed.
- Rotation uses `StaticKeyStore` (config-driven, rotate = change config + redeploy) plus `MemoryKeyStore` with `rotate()` for dev, tests and single-instance setups.
- Nothing is published to npm in this phase; publishing is the last step of the whole project.

## Global Constraints

- Node runtime floor `>=22.12.0`, dev on 24. Every Bash call: `source ~/.nvm/nvm.sh && nvm use 24`.
- Nest peers stay `^11.0.0 || ^12.0.0`. Compat apps must pass on Nest 11 (CJS) and 12 (ESM), and on Node 22.12.0.
- `jose` range `^6.3.0` (6.3.1 is younger than `minimumReleaseAge` 7 days and will not resolve). `jose` is a `dependency` of `auth-crypto` only.
- Allow-list, exactly: `Ed25519`, `ES256`, `ES384`, `PS256`, `RS256`. The default is `Ed25519` (RFC 9864 fully-specified identifier). Never accept `none`, `HS*`, `EdDSA`, or any alg the key was not imported for.
- RSA: refuse modulus < 2048; for 2048–3071, warn (spec §4.1 "≥ 3072"). EC: the curve must match the alg (P-256 for ES256, P-384 for ES384).
- kid = RFC 7638 SHA-256 thumbprint of the public JWK and always present in the JWS header. Duplicate kids are a boot error.
- Errors and logs never contain key material or token contents. Guard failures are always `UnauthorizedException` with a generic message.
- No new runtime deps besides `jose` and the workspace package. `@nestjs/jwt`, `@nestjs/passport`, `passport`, `passport-jwt`, `jwks-rsa` and `@types/passport-jwt` are removed everywhere (package, compat apps, lockfile).
- Coverage ≥ 80 % on every metric in both packages.
- Conventional commits, one or more per task, on branch `chore/phase2-keystore`. Never push to main and never force-push. Do not publish.

## Review Focus

1. **Rotation without downtime.** A resource server that fetched the JWKS a second ago must accept a token signed right after `rotate()`. This is why the plan adds the `next` key status: the next key is published before it signs. Pinned by the Task 8 rotation e2e.
2. **Algorithm confusion.** A token with header `HS256` signed using the RSA public PEM as HMAC secret, `alg: none`, or `ES256` against an Ed25519 kid, must be rejected before the signature check. Pinned in Task 3.
3. **Hostile JWKS endpoint:** slow response, huge body, non-JSON, keys without kid, private members (`d`) in the published JWKS. The fetch has to time out and the size has to be capped. Unusable keys are skipped, and the JWKS is never treated as an empty success. Pinned in Task 4.
4. **Retiring key expiry.** In `MemoryKeyStore`, after `gracePeriodMs`, tokens signed by the retired key are rejected by the issuer's guards, and the key leaves the JWKS. Pinned in Task 2 and Task 8.
5. **Issuer and client in one app.** Both modules imported together must each validate with their own keys and rules (the phase-1 known limitation). Pinned in Task 7.

---

### Task 1: `@mik3dev/auth-crypto` scaffold, algorithms and key import

**Files:**
- Create: `packages/auth-crypto/{package.json,tsconfig.json,tsdown.config.mjs,vitest.config.ts,README.md}`
- Create: `packages/auth-crypto/src/{index.ts,algorithms.ts,errors.ts,keys.ts}`
- Create: `packages/auth-crypto/src/__fixtures__/keys.ts`
- Test: `packages/auth-crypto/src/keys.spec.ts`

**Interfaces:**
- Produces:
  ```ts
  export const SIGNING_ALGORITHMS: readonly ['Ed25519', 'ES256', 'ES384', 'PS256', 'RS256'];
  export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];
  export const DEFAULT_ALGORITHM: SigningAlgorithm; // 'Ed25519'
  export const MIN_RSA_MODULUS_LENGTH = 2048;
  export const RECOMMENDED_RSA_MODULUS_LENGTH = 3072;
  export type KeyStatus = 'next' | 'active' | 'retiring';
  export interface KeyInput {
    privateKey?: string;   // PEM (PKCS#8) or JWK JSON string
    publicKey?: string;    // PEM (SPKI) or JWK JSON string
    alg?: SigningAlgorithm; // inferred when omitted: ed25519→Ed25519, P-256→ES256, P-384→ES384, rsa→RS256
    status?: KeyStatus;     // default 'active'
  }
  export interface PublicJwk { kty: string; kid: string; alg: SigningAlgorithm; use: 'sig'; crv?: string; x?: string; y?: string; n?: string; e?: string }
  export interface ManagedKey {
    readonly kid: string; readonly alg: SigningAlgorithm; readonly status: KeyStatus;
    readonly publicKey: KeyObject; readonly privateKey?: KeyObject;
    readonly publicJwk: PublicJwk; readonly warnings: readonly string[];
  }
  export class KeyError extends Error {}   // name 'KeyError'; message never contains key material
  export function importKey(input: KeyInput): Promise<ManagedKey>;
  ```

- [ ] **Step 1: Scaffold the package.** Mirror `packages/nestjs-auth`:
  - `type: module`, the same `exports` map shape, `engines`, `publishConfig`, and `files: ["dist"]`.
  - `dependencies: { "jose": "^6.3.0" }`.
  - devDeps limited to `@vitest/coverage-v8`, `vitest`, `tsdown`, `publint`, `@arethetypeswrong/cli`, and `@swc/core` + `unplugin-swc` only if needed (no decorators here, so the plain esbuild transform is enough; skip swc).
  - scripts `build`, `typecheck`, `lint`, `test`, `check:package`, `prepack`, the same as nestjs-auth.
  - `vitest.config.ts` uses the same coverage thresholds of 80.

  Then run `pnpm install`. Expected: lockfile gains `jose@6.3.0`, no `minimumReleaseAge` error.

- [ ] **Step 2: Write the failing tests** in `keys.spec.ts`. Generate keys at runtime in `__fixtures__/keys.ts`:
  - `ed25519Pem()`
  - `ecPem(curve)`
  - `rsaPem(bits)`
  - `toJwkJson(keyObject)`

  Test cases:
  - `imports an Ed25519 PEM pair, infers alg Ed25519, kid equals calculateJwkThumbprint(publicJwk)`
  - `imports a private key alone and derives the public key`
  - `imports a public key alone (verification-only key, no privateKey)`
  - `accepts JWK JSON strings as well as PEM`
  - `infers ES256 for P-256 and ES384 for P-384`
  - `infers RS256 for RSA and accepts explicit PS256`
  - `rejects a key whose type does not match alg` (`Ed25519` key + `alg: 'ES256'` → `KeyError` /does not match alg ES256/)
  - `rejects EC curves outside the allow-list` (secp256k1 → `KeyError`)
  - `rejects RSA < 2048` (1024 bits → `KeyError` /at least 2048/)
  - `warns for RSA 2048` (`warnings` has one entry matching /3072/)
  - `rejects a mismatched private/public pair` → `KeyError` /does not match/
  - `rejects an alg outside the allow-list` (`'HS256'` cast → `KeyError`)
  - `rejects literal "\n" sequences with a hint` (same message as the phase 1 validation)
  - `error messages never contain key material`: for every rejection above, `message` does not include any 40-char substring of the input
  - `publicJwk carries only public members` (no `d`, `p`, `q`, `dp`, `dq`, `qi`; has `kid`, `alg`, `use: 'sig'`)
  - `rejects input with neither privateKey nor publicKey`

- [ ] **Step 3: Run.** `pnpm --filter @mik3dev/auth-crypto test`. Expected: FAIL, module `./keys` not found.

- [ ] **Step 4: Implement `importKey` in `keys.ts`.**
  - Parse with `createPrivateKey` / `createPublicKey`. A string starting with `{` is passed as `{ key: JSON.parse(s), format: 'jwk' }`.
  - Pair match compares SPKI DER, as in phase 1 `options.validation.ts`.
  - Build `publicJwk` from `publicKey.export({ format: 'jwk' })`, picking only `kty,crv,x,y,n,e`.
  - Compute kid with jose `calculateJwkThumbprint`.

  Errors are `KeyError` with the field name only. Keep `algorithms.ts` as the single table mapping alg to key type, curve and minimum size.

- [ ] **Step 5: Run.** Same command. Expected: PASS, coverage ≥ 80 %.

- [ ] **Step 6: Commit.** `feat(auth-crypto): add package with algorithm allow-list and key import`

### Task 2: Key stores

**Files:**
- Create: `packages/auth-crypto/src/key-store.ts`
- Test: `packages/auth-crypto/src/key-store.spec.ts`

**Interfaces:**
- Consumes: `importKey`, `ManagedKey`, `KeyInput`, `SigningAlgorithm`, `DEFAULT_ALGORITHM` (Task 1).
- Produces:
  ```ts
  export interface KeyStore {
    getActiveSigningKey(): Promise<ManagedKey>;        // status 'active', has privateKey
    getVerificationKeys(): Promise<ManagedKey[]>;      // next + active + unexpired retiring
    rotate?(): Promise<ManagedKey>;                    // returns the new active key
  }
  export class StaticKeyStore implements KeyStore {
    static create(inputs: KeyInput[]): Promise<StaticKeyStore>;
  }
  export interface MemoryKeyStoreOptions { alg?: SigningAlgorithm; gracePeriodMs: number; now?: () => number }
  export class MemoryKeyStore implements KeyStore {
    static generate(options: MemoryKeyStoreOptions): Promise<MemoryKeyStore>;
    rotate(): Promise<ManagedKey>;
  }
  ```

- [ ] **Step 1: Write the failing tests.**
  - StaticKeyStore:
    - `StaticKeyStore: single key defaults to active and signs`
    - `StaticKeyStore: rejects zero keys`
    - `StaticKeyStore: rejects zero or several active keys` (/exactly one active/)
    - `StaticKeyStore: active key without privateKey is rejected`
    - `StaticKeyStore: rejects duplicate kids` (same PEM twice, once `active` once `retiring` → /duplicate kid/)
    - `StaticKeyStore: verification keys include next, active and retiring`
  - MemoryKeyStore:
    - `MemoryKeyStore.generate: Ed25519 by default, one active and one next key`
    - `MemoryKeyStore.rotate: next becomes active, old active becomes retiring, a new next is generated`
    - `MemoryKeyStore.rotate: the new active kid was already in getVerificationKeys() before rotate` (the zero-downtime invariant)
    - `MemoryKeyStore: retiring key leaves getVerificationKeys() once now >= retiredAt + gracePeriodMs` (fake `now`)
    - `MemoryKeyStore.generate: rejects gracePeriodMs <= 0 or non-finite`
    - `MemoryKeyStore.generate: honours alg ES256`

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/auth-crypto test key-store`. Expected: FAIL, module not found.

- [ ] **Step 3: Implement.**
  - `MemoryKeyStore` generates keys with `generateKeyPair` from `node:crypto` (ed25519 / ec P-256 / P-384 / rsa 3072) and imports them through `importKey`.
  - Retiring entries keep a `retiredAt`.
  - `ManagedKey` objects are immutable; a status change creates a new object.
  - `// ponytail:` comment: in-memory keys are lost on restart and not shared across instances; use `StaticKeyStore` or a KMS adapter in production.

- [ ] **Step 4: Run.** Same command. Expected: PASS.

- [ ] **Step 5: Commit.** `feat(auth-crypto): add static and in-memory key stores with next/active/retiring states`

### Task 3: JWT sign, verify, local resolvers and JWKS output

**Files:**
- Create: `packages/auth-crypto/src/jwt.ts`, `packages/auth-crypto/src/jwks.ts`
- Test: `packages/auth-crypto/src/jwt.spec.ts`, `packages/auth-crypto/src/jwks.spec.ts`

**Interfaces:**
- Consumes: `ManagedKey`, `KeyStore`, `SigningAlgorithm`, `SIGNING_ALGORITHMS` (Tasks 1–2).
- Produces:
  ```ts
  export type ExpiresIn = number | string; // seconds, or jose timespan ("15m", "7d")
  export interface SignOptions { issuer: string; audience: string; expiresIn: ExpiresIn }
  export function signJwt(key: ManagedKey, claims: Record<string, unknown>, options: SignOptions): Promise<string>;
  export interface JwsHeaderLike { alg?: string; kid?: string }
  export type KeyResolver = (header: JwsHeaderLike) => Promise<KeyObject>;
  export function localKeyResolver(keys: readonly ManagedKey[]): KeyResolver;
  export function keyStoreResolver(store: KeyStore): KeyResolver;      // re-reads the store each call
  export interface VerifyOptions { issuer: string; audience: string; algorithms: readonly SigningAlgorithm[]; clockToleranceSec?: number }
  export class TokenError extends Error {}   // name 'TokenError'; generic message, jose error as `cause`
  export function verifyJwt(token: string, resolver: KeyResolver, options: VerifyOptions): Promise<Record<string, unknown>>;
  export function toPublicJwks(keys: readonly ManagedKey[]): { keys: PublicJwk[] };
  ```

- [ ] **Step 1: Write the failing tests.**

  Signing:
  - `signJwt: header is { alg, kid, typ: 'JWT' }; iss, aud, iat, exp set; number expiresIn means seconds from now`
  - `signJwt: refuses a key without privateKey`

  Verification:
  - `verifyJwt: round-trips for every alg in SIGNING_ALGORITHMS`
  - `verifyJwt: requires sub and exp` (tokens built with jose `SignJWT` directly, missing each → `TokenError`)
  - `verifyJwt: rejects wrong iss, wrong aud, expired, nbf in the future; clockToleranceSec widens the window`

  Algorithm confusion:
  - `verifyJwt: rejects alg none`
  - `verifyJwt: rejects HS256 signed with the RSA public PEM as secret` (the classic confusion; build it with `createHmac`)
  - `verifyJwt: rejects a header alg that differs from the resolved key's alg` (Ed25519 kid, header `ES256`)
  - `verifyJwt: rejects an alg outside options.algorithms`

  Resolvers:
  - `localKeyResolver: unknown kid → TokenError; no kid with a single key → that key; no kid with several keys → TokenError`
  - `keyStoreResolver: sees keys added by MemoryKeyStore.rotate() without rebuilding`

  JWKS output:
  - `toPublicJwks: one JWK per key, only public members, kid/alg/use present`

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/auth-crypto test jwt jwks`. Expected: FAIL, modules not found.

- [ ] **Step 3: Implement.**
  - Use jose `SignJWT` / `jwtVerify` with `algorithms` and `requiredClaims: ['sub', 'exp']`.
  - The resolver checks `header.alg === key.alg` before returning the key, so the alg/key binding does not rely on jose alone.
  - A number `expiresIn` becomes `` `${n}s` ``, because jose reads numbers as absolute epoch.
  - Every jose failure is wrapped as `new TokenError('Invalid token', { cause })`.

- [ ] **Step 4: Run.** Same command. Expected: PASS.

- [ ] **Step 5: Commit.** `feat(auth-crypto): sign and verify JWTs with jose behind an algorithm allow-list`

### Task 4: Remote JWKS resolver

**Files:**
- Create: `packages/auth-crypto/src/remote-jwks.ts` (port of `packages/nestjs-auth/src/strategies/jwks-key-resolver.ts`)
- Test: `packages/auth-crypto/src/remote-jwks.spec.ts` (port the 14 tests of `jwks-key-resolver.spec.ts`, then add the new ones)

**Interfaces:**
- Consumes: `KeyResolver`, `SigningAlgorithm`, `TokenError` (Task 3); `importKey` (Task 1) to turn fetched public JWKs into `ManagedKey`.
- Produces:
  ```ts
  export interface RemoteJwksOptions {
    algorithms?: readonly SigningAlgorithm[]; // default SIGNING_ALGORITHMS
    cooldownMs?: number;   // default 30_000
    maxAgeMs?: number;     // default 600_000
    timeoutMs?: number;    // default 5_000
    maxBytes?: number;     // default 65_536
    onRefreshError?: (error: unknown) => void;
    now?: () => number;
    fetch?: typeof globalThis.fetch; // injectable for tests
  }
  export class RemoteJwks {
    constructor(url: string, options?: RemoteJwksOptions);
    readonly resolver: KeyResolver;
  }
  ```

- [ ] **Step 1: Port the existing tests** to the new API. Keep the same behaviours:
  - cache the whole set
  - one fetch per cooldown, whatever kids attackers send
  - shared in-flight fetch
  - stale-while-revalidate for known kids
  - stale keys kept on refresh failure, plus `onRefreshError`
  - `JWKS unavailable` when nothing is cached

  Then add:
  - `aborts a fetch slower than timeoutMs`
  - `rejects a body larger than maxBytes` (streamed byte count, not Content-Length alone)
  - `rejects non-JSON and a missing keys array`
  - `skips keys without kid, with an alg outside the allow-list, or that importKey refuses; reports "no usable keys" when none survive`
  - `rejects a token header without kid` (a remote JWKS always needs a kid; this resolves the phase-1 deferred kid-less collapse)
  - `rejects a fetched JWK carrying private members (d)` (skipped, not imported as a signing key)
  - `last key wins is gone: duplicate kids in the JWKS make that kid unusable`

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/auth-crypto test remote-jwks`. Expected: FAIL, module not found.

- [ ] **Step 3: Implement** on native `fetch`:
  - `signal: AbortSignal.timeout(timeoutMs)`, `redirect: 'error'`.
  - Read the body as a stream, aborting past `maxBytes`.
  - Header parsing runs before any fetch, as today.

- [ ] **Step 4: Run.** Same command. Expected: PASS. Then run the whole package: `pnpm --filter @mik3dev/auth-crypto test && pnpm --filter @mik3dev/auth-crypto build && pnpm --filter @mik3dev/auth-crypto check:package`. Expected: all pass, publint "All good", attw "No problems".

- [ ] **Step 5: Commit.** `feat(auth-crypto): remote JWKS resolver with timeout, size cap and strict kid handling`

### Task 5: Nest options and boot validation on `auth-crypto`

**Files:**
- Modify: `packages/nestjs-auth/package.json` (add `"@mik3dev/auth-crypto": "workspace:^"` to `dependencies`)
- Modify: `packages/nestjs-auth/{tsconfig.json,vitest.config.ts,tsdown.config.mjs}`
- Modify: `packages/nestjs-auth/src/interfaces.ts`, `packages/nestjs-auth/src/options.validation.ts`
- Modify: `packages/nestjs-auth/src/__fixtures__/keys.ts`
- Test: `packages/nestjs-auth/src/options.validation.spec.ts`

**Interfaces:**
- Consumes: `KeyInput`, `KeyStore`, `SigningAlgorithm`, `SIGNING_ALGORITHMS`, `ExpiresIn` (auth-crypto).
- Produces:
  ```ts
  export interface AuthModuleOptions {
    keys?: KeyInput[];      // exactly one of keys / keyStore
    keyStore?: KeyStore;
    issuer: string; audience: string;
    accessTokenExpiresIn: ExpiresIn; refreshTokenExpiresIn: ExpiresIn;
    clockToleranceSec?: number;  // default 0, max 300
  }
  export interface AuthClientModuleOptions {
    keys?: KeyInput[];      // public keys; exactly one of keys / jwksUrl
    jwksUrl?: string; allowInsecureJwksUrl?: boolean;
    algorithms?: SigningAlgorithm[]; // default SIGNING_ALGORITHMS; must be a non-empty subset
    allowMissingTokenUse?: boolean;
    issuer: string; audience: string;
    clockToleranceSec?: number;
  }
  export function assertAuthModuleOptions(o: unknown): asserts o is AuthModuleOptions;       // sync shape checks
  export function assertAuthClientModuleOptions(o: unknown): asserts o is AuthClientModuleOptions;
  ```
  Key contents are validated asynchronously by `importKey` / `StaticKeyStore.create` inside the module's provider factory (Task 7). They still fail at boot.

- [ ] **Step 1: Wire workspace resolution.** Typecheck and tests read `auth-crypto` from source; the build keeps it external:
  - `tsconfig.json` → `paths: { "@mik3dev/auth-crypto": ["../auth-crypto/src/index.ts"] }`
  - `vitest.config.ts` → `resolve.alias` with the same mapping
  - `tsdown.config.mjs` → `external: ['@mik3dev/auth-crypto']`

- [ ] **Step 2: Rewrite the validation tests.**
  - Drop the PEM/RSA cases; they moved to auth-crypto.
  - Keep the issuer/audience and expiresIn cases.
  - Add:
    - `issuer: requires exactly one of keys or keyStore`
    - `issuer: keys must be a non-empty array`
    - `issuer: keyStore must expose getActiveSigningKey and getVerificationKeys`
    - `client: requires exactly one of keys or jwksUrl`
    - `client: algorithms must be a non-empty subset of SIGNING_ALGORITHMS` (`['HS256']` → error, `[]` → error)
    - `clockToleranceSec must be a finite number in [0, 300]`
    - `expiresIn: rejects "15  m" (double space), which jose does not parse` (tighten `TIMESPAN` to a single optional space, matching jose's parser)

- [ ] **Step 3: Run** `pnpm --filter @mik3dev/nestjs-auth exec vitest run options.validation`. Expected: FAIL on the new cases.

- [ ] **Step 4: Implement.**
  - Define `ExpiresIn` in auth-crypto and re-export it; delete the `@nestjs/jwt` import from `interfaces.ts`.
  - `JwtPayload` stays.
  - Fixtures: replace `rsaPair`-based `serverOptions`/`clientOptions` with Ed25519 `keys`, and keep `rsaPair` for the RS256 cases.

- [ ] **Step 5: Run.** Same command. Expected: PASS.

- [ ] **Step 6: Commit.** `feat(nestjs-auth)!: options take keys or a KeyStore instead of RSA PEM pairs`

### Task 6: Issuer signing and JWKS from the KeyStore

**Files:**
- Modify: `packages/nestjs-auth/src/authentication.service.ts`, `packages/nestjs-auth/src/jwks.controller.ts`, `packages/nestjs-auth/src/tokens.ts`
- Delete: `packages/nestjs-auth/src/jwks.service.ts`
- Test: `packages/nestjs-auth/src/authentication.service.spec.ts`, `packages/nestjs-auth/src/jwks.controller.spec.ts`

**Interfaces:**
- Consumes: `KeyStore`, `signJwt`, `toPublicJwks`, `PublicJwk` (auth-crypto).
- Produces:
  - `tokens.ts` adds `AUTH_KEY_STORE`, `ACCESS_TOKEN_VERIFIER`, `REFRESH_TOKEN_VERIFIER`, `CLIENT_TOKEN_VERIFIER`, and removes `JWKS_SERVICE`.
  - `AuthenticationService(@Inject(AUTH_KEY_STORE) store: KeyStore, @Inject(AUTH_MODULE_OPTIONS) options)` keeps `signAccessToken` / `signRefreshToken` and the reserved-claim stripping. It now throws `Error('payload.sub must be a non-empty string')` when `sub` is missing (phase-1 deferred minor).
  - `JwksController(@Inject(AUTH_KEY_STORE) store)` serves `GET .well-known/jwks.json` → `toPublicJwks(await store.getVerificationKeys())`, with `Cache-Control: public, max-age=300`. The memo is dropped: the store already holds the computed JWKs, and rotation must show up immediately.

- [ ] **Step 1: Rewrite the tests** against a real `MemoryKeyStore`:
  - `signs with the active key: header kid equals store active kid, alg Ed25519`
  - `strips iss/aud/exp/iat/nbf/token_use from the caller payload` (kept)
  - `rejects a payload without sub`
  - `after rotate(), new tokens carry the new kid`
  - `jwks lists next + active + retiring kids, public members only`
  - `jwks reflects rotate() without restart`
  - `jwks errors are logged without key material and return 500` (store whose `getVerificationKeys` rejects)

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/nestjs-auth exec vitest run authentication.service jwks.controller`. Expected: FAIL.

- [ ] **Step 3: Implement** as described in Interfaces.

- [ ] **Step 4: Run.** Same command. Expected: PASS.

- [ ] **Step 5: Commit.** `feat(nestjs-auth)!: sign tokens and serve the JWKS from the KeyStore`

### Task 7: Native guards; Passport removed

**Files:**
- Create: `packages/nestjs-auth/src/verification/{token-verifier.ts,claims.ts,extractors.ts}` (`claims.ts` moved from `strategies/`)
- Modify: `packages/nestjs-auth/src/guards/{jwt.guard.ts,refresh.guard.ts,jwt-client.guard.ts}`
- Modify: `packages/nestjs-auth/src/authentication.module.ts`, `packages/nestjs-auth/src/authentication-client.module.ts`, `packages/nestjs-auth/src/index.ts`, `packages/nestjs-auth/package.json`
- Delete: `packages/nestjs-auth/src/strategies/**`, `packages/nestjs-auth/src/__fixtures__/passport.ts`
- Test: `packages/nestjs-auth/src/guards/guards.spec.ts` (replaces `strategies.spec.ts`), `authentication.module.spec.ts`, `authentication-client.module.spec.ts`

**Interfaces:**
- Consumes: `verifyJwt`, `KeyResolver`, `keyStoreResolver`, `localKeyResolver`, `RemoteJwks`, `StaticKeyStore`, `importKey` (auth-crypto); tokens from Task 6.
- Produces:
  ```ts
  // verification/token-verifier.ts (internal)
  export type TokenExtractor = (request: unknown) => string | undefined;
  export class TokenVerifier {
    constructor(resolver: KeyResolver, options: VerifyOptions, rule: TokenUseRule, extract: TokenExtractor);
    verify(request: unknown): Promise<JwtPayload>; // throws UnauthorizedException('Unauthorized')
  }
  // verification/extractors.ts
  export const fromBearerHeader: TokenExtractor;          // exactly "Bearer <jwt>", case-insensitive scheme
  export const fromBodyField: (field: string) => TokenExtractor;
  // guards: same exported class names, now `implements CanActivate`
  JwtAuthGuard        → ACCESS_TOKEN_VERIFIER  (rule 'access', bearer)
  JwtRefreshGuard     → REFRESH_TOKEN_VERIFIER (rule 'refresh', body 'refresh_token')
  JwtClientAuthGuard  → CLIENT_TOKEN_VERIFIER  (rule 'access' or 'not-refresh', bearer)
  // each sets request.user = payload and returns true
  ```

Module wiring:
- Issuer: `AUTH_KEY_STORE` factory = `o.keyStore ?? StaticKeyStore.create(o.keys)`. It logs every key `warnings` entry through `Logger.warn` at boot. Both verifiers use `keyStoreResolver(store)`, with algorithms taken from the store's keys.
- Client: `CLIENT_TOKEN_VERIFIER` factory uses `new RemoteJwks(url, { algorithms, onRefreshError: logger.warn })` or `localKeyResolver(await Promise.all(keys.map(importKey)))`.
- `PassportModule` is removed from `imports`.

- [ ] **Step 1: Write the failing tests** (`guards.spec.ts`). Use real verifiers and a minimal `ExecutionContext` built from a plain request object.

  Ported from `strategies.spec.ts`:
  - required claims
  - token_use rules
  - `allowMissingTokenUse`
  - wrong iss/aud
  - expired token

  New:
  - `bearer extractor rejects "Bearer" with no token, "Basic x", two tokens, and a header array`
  - `refresh guard reads only body.refresh_token`
  - `failure is UnauthorizedException with message "Unauthorized" and no jose details`
  - `issuer and client modules in one app: JwtAuthGuard validates with issuer keys, JwtClientAuthGuard with client keys, neither accepts the other's foreign token` (Review Focus 5)
  - `boot fails for an invalid key in keys (KeyError surfaced by app.init())`
  - `boot logs a warning for RSA 2048`

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/nestjs-auth exec vitest run guards module`. Expected: FAIL.

- [ ] **Step 3: Implement, then remove the Passport stack.**
  - Delete the strategies.
  - Remove from `package.json` peers/devDeps: `@nestjs/jwt`, `@nestjs/passport`, `passport`, `passport-jwt`, `jwks-rsa`, `@types/passport-jwt`. Also drop `rxjs` from peers if `check:package` shows no dist import of it.
  - Update keywords: drop `passport`, add `jose`, `ed25519`.
  - Re-export from `index.ts` the auth-crypto names consumers need: `KeyInput`, `KeyStore`, `StaticKeyStore`, `MemoryKeyStore`, `SigningAlgorithm`, `SIGNING_ALGORITHMS`, `ExpiresIn`.
  - Run `pnpm install`.

- [ ] **Step 4: Run** `pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm --filter @mik3dev/nestjs-auth check:package`. Expected:
  - all green, coverage ≥ 80 % in both packages
  - "dist imports: all declared"
  - `grep -c "@mik3dev/auth-crypto" packages/nestjs-auth/dist/index.mjs` ≥ 1 (kept external, not bundled)
  - `grep -rE "passport|jwks-rsa|@nestjs/jwt" packages/*/src packages/*/package.json` empty

- [ ] **Step 5: Commit.** `feat(nestjs-auth)!: native guards on jose, drop Passport, jwks-rsa and @nestjs/jwt`

### Task 8: End-to-end rotation, compat apps, CI and docs

**Files:**
- Modify: `packages/nestjs-auth/src/auth.integration.spec.ts`
- Modify: `tests/compat-nest11/package.json`, `tests/compat-nest12/package.json`, `tests/fixtures/{app.cjs,cases.cjs}`
- Modify: `.github/workflows/ci.yml` (`check:package` for both packages; the audit comment no longer mentions jose@4 via jwks-rsa)
- Modify: `packages/nestjs-auth/README.md`, `packages/auth-crypto/README.md`, `CLAUDE.md`, `docs/specs/2026-12-13-revamp-design.md` (§4.2 add the `next` state; §11 close the Passport question: native guards)

**Interfaces:**
- Consumes: everything above. Produces nothing new.

- [ ] **Step 1: Write the failing e2e cases** in `auth.integration.spec.ts`. The setup is an issuer app on `MemoryKeyStore` plus a resource server on its live JWKS over http with `allowInsecureJwksUrl`.
  - `rotation without downtime: client validates token A (fetches JWKS); issuer rotate(); token B, signed by the new key, is accepted by the client with no new JWKS fetch` (spy on the issuer's JWKS route hit count)
  - `after gracePeriodMs, token A is rejected by the issuer guard and its kid is gone from the JWKS` (fake `now` in the store)
  - `refresh token is rejected by the client guard; access token is rejected by the refresh guard` (kept)
  - `ES256 and RS256 issuers interoperate with a client restricted to algorithms: ['ES256'] (RS256 token rejected)`

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/nestjs-auth exec vitest run auth.integration`. Expected: the new cases FAIL.

- [ ] **Step 3: Update the compat apps and docs.**
  - Compat apps:
    - Remove the Passport/jwt/jwks-rsa deps from both compat `package.json` files.
    - `app.cjs` builds the issuer with Ed25519 `keys`.
    - `cases.cjs` asserts one `OKP`/`Ed25519` JWK with `alg: 'Ed25519'` and kid length 43.
    - Add a case `issuer and client guards coexist in one app`.
  - README:
    - new options
    - `keys` / `keyStore`
    - the rotation runbook for `StaticKeyStore`: add key as `next` → deploy → wait ≥ 15 min (10 min client cache + 5 min Cache-Control) → promote to `active`, old to `retiring` → deploy → remove after the refresh TTL
    - `MemoryKeyStore` caveat
    - breaking changes vs 1.0.0-alpha.0 (strategies removed, options renamed, kid now a thumbprint, Passport no longer needed)
  - CLAUDE.md: architecture and token rules sections; drop the Passport known limitation.

- [ ] **Step 4: Run the full pipeline.**

  ```bash
  pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test && pnpm build \
    && pnpm --filter @mik3dev/auth-crypto check:package && pnpm --filter @mik3dev/nestjs-auth check:package \
    && pnpm test:compat && pnpm audit --prod --audit-level high
  ```

  Then run the compat tests on the floor: `nvm use 22.12.0`, then `node --test test.cjs` in `tests/compat-nest11` and `node --test test.mjs` in `tests/compat-nest12`.

  Expected:
  - everything green
  - compat passes on Nest 11 and 12
  - Node 22.12.0 loads jose through `require(esm)` in the CJS app
  - audit shows no high findings; the jose@4 moderate is gone

- [ ] **Step 5: Commit.** `test: end-to-end key rotation and compat apps on Ed25519`, then `docs: document key stores, rotation runbook and phase 2 breaking changes`.

---

## Rulings made while planning

- **`next` key status added** (spec §4.2 lists active → retiring → revoked). Without a pre-published key, a resource server inside its 30 s JWKS cooldown rejects every token signed by a freshly rotated key. `next` is additive and costs one extra key in the JWKS. If wrong, drop the state and accept a ≤ 30 s window of 401s after rotation.
- **`Ed25519` alg identifier, not `EdDSA`.** RFC 9864 deprecates the polymorphic `EdDSA`; jose 6.3 supports `Ed25519`. Cost: third-party verifiers that only know `EdDSA` cannot validate our default tokens; they can use ES256.
- **RSA 2048–3071 warns instead of refusing.** Spec §4.1 says "≥ 3072 enforced; < 2048 refused". Cost: an operator may ignore the warning.
- **A remote JWKS requires `kid` in the token header.** This removes the phase-1 kid-less collapse; our issuer always sets kid. Cost: a third-party issuer that omits kid needs `keys` instead of `jwksUrl`.
- **`revoked` is removal.** A revoked key is simply deleted from config or dropped from the memory store.
- **Workspace source resolution via tsconfig `paths` + Vitest alias, with tsdown `external`.** This avoids a build step before typecheck and test. Cost: if tsdown resolved the path, auth-crypto would be bundled; Task 7 Step 4 greps the dist for the import.
