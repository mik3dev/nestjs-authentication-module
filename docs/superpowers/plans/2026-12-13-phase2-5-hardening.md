# Phase 2.5 — Hardening after branch review Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the regressions and weaknesses that the independent code and security reviews found on `chore/phase2-keystore`, on the same branch, before the PR.

**Architecture:** There are two tasks, one per package. Task 1 hardens `@mik3dev/auth-crypto`. Task 2 makes the Nest modules global, tightens option validation, surfaces key-store outages, and widens the public exports. It consumes Task 1's new options.

**Tech Stack:** jose 6.3, node:crypto, NestJS 11/12, Vitest.

**Spec:** `docs/specs/2026-12-13-revamp-design.md`; phase plan `docs/superpowers/plans/2026-12-13-phase2-crypto-core.md` (its Global Constraints still bind).

## Global Constraints

- Every constraint of `docs/superpowers/plans/2026-12-13-phase2-crypto-core.md` § Global Constraints still applies.
- Errors and logs never contain key material or token contents. Guard failures stay `UnauthorizedException('Unauthorized')`.
- TDD: write each new test first and watch it fail before fixing.
- No new dependencies. Never publish, never push, never use `--no-verify`.

## Review Focus

1. A guarded controller in a feature module that does not import the auth module must boot and enforce auth. (Task 2)
2. A third-party token whose `kid` is not our thumbprint must validate against local `keys` that carry that kid. (Tasks 1 and 2)
3. The string `"false"` for a boolean option must fail at boot instead of enabling the weaker rule. (Task 2)
4. A `KeyStore` that throws must give a 401 plus a throttled log line, never silence. (Tasks 1 and 2)
5. An `http:` JWKS URL used directly with `RemoteJwks` must be refused unless it is explicitly allowed. (Task 1)

---

### Task 1: auth-crypto hardening

**Files:**
- Modify: `packages/auth-crypto/src/{keys.ts,key-store.ts,jwt.ts,remote-jwks.ts,errors.ts}`
- Create: `packages/auth-crypto/src/jwk-members.ts` (single source for the `PUBLIC_MEMBERS` / `PRIVATE_MEMBERS` lists now duplicated in keys.ts, jwks.ts and remote-jwks.ts)
- Test: the matching `*.spec.ts`

**Interfaces:**
- Produces:
  - `KeyInput.kid?: string`. When it is set, it is the key's kid. Otherwise the JWK input's own `kid` member is used when it is a string. Otherwise the RFC 7638 thumbprint is used. The kid must be a non-empty string of at most 256 chars; anything else is a `KeyError` naming `kid`.
  - `RemoteJwksOptions.allowInsecureUrl?: boolean` (default `false`). Without it the URL must be `https:`.
  - `RemoteJwks` failures with nothing cached reject with `TokenError({ cause: { name: 'JwksUnavailable' } })`, not a plain `Error`.
  - `verifyJwt`: when the resolver throws something that is not a `TokenError`, the result is `TokenError({ cause: { name: 'KeyResolutionError' } })`.

- [ ] **Step 1: Write the failing tests.**

  keys.spec:
  - `kid option overrides the thumbprint`
  - `a JWK input's own kid is kept`
  - `kid option wins over the JWK kid`
  - `rejects an empty, non-string or >256-char kid`

  key-store.spec:
  - `MemoryKeyStore.rotate: the retiring key has no privateKey`
  - `StaticKeyStore: privateKey of a retiring input is dropped`
  - `StaticKeyStore: honours custom kids and still rejects duplicates`

  remote-jwks.spec:
  - `rejects an http: url unless allowInsecureUrl`
  - `rejects data: and file: urls even with allowInsecureUrl`. Only `https:` is allowed, plus `http:` when allowInsecureUrl is set.
  - `skips a JWK whose use is not "sig"`
  - `skips a JWK whose key_ops lacks "verify"`
  - `cold failure rejects with TokenError cause JwksUnavailable`

  jwt.spec:
  - `a resolver that throws a plain Error yields TokenError cause KeyResolutionError`
  - `a resolver TokenError keeps its own cause name`

- [ ] **Step 2: Run.** `pnpm --filter @mik3dev/auth-crypto test`. Expected: the new cases FAIL.

- [ ] **Step 3: Implement.**
  - Replace the size-limit message-string compare in remote-jwks with a sentinel error class.
  - Fix the `KeyStore` doc comment: `getVerificationKeys` runs on every verification and every JWKS request, so custom stores must be cheap and cached (for example memoised with a short TTL).
  - Update the existing remote-jwks tests that expected `'JWKS unavailable'` from a plain `Error`.

- [ ] **Step 4: Run** `pnpm --filter @mik3dev/auth-crypto test && pnpm --filter @mik3dev/auth-crypto build && pnpm --filter @mik3dev/auth-crypto check:package`. Expected: all pass, coverage ≥ 80 %.

- [ ] **Step 5: Commit.** `fix(auth-crypto): custom kids, https-only RemoteJwks, use/key_ops checks, no retiring private keys`

### Task 2: nestjs-auth hardening

**Files:**
- Modify: `packages/nestjs-auth/src/{authentication.module.ts,authentication-client.module.ts,options.validation.ts,interfaces.ts,index.ts,verification/token-verifier.ts}`, `packages/nestjs-auth/package.json`
- Modify: `packages/nestjs-auth/README.md`, `packages/auth-crypto/README.md`, `CLAUDE.md`
- Test: `authentication.module.spec.ts`, `authentication-client.module.spec.ts`, `options.validation.spec.ts`, `guards/guards.spec.ts`, `auth.integration.spec.ts`

**Interfaces:**
- Consumes: `KeyInput.kid`, `RemoteJwksOptions.allowInsecureUrl`, cause names `JwksUnavailable` / `KeyResolutionError` (Task 1).
- Produces:
  - Both dynamic modules return `global: true`.
  - `AuthClientModuleOptions.keys[].kid` (via `KeyInput`).
  - `index.ts` also re-exports `importKey`, `KeyError`, `TokenError`, `type ManagedKey`, `type PublicJwk`.
  - `JwtPayload.aud?: string | string[]`.

- [ ] **Step 1: Write the failing tests.**
  - `guarded controller in a feature module that does not import AuthenticationModule boots and returns 401 without token, 200 with one`, and the same for `AuthenticationClientModule` (this is Review Focus 1).
  - `client with local keys { publicKey, kid: 'provider-kid-1' } accepts a token whose header kid is provider-kid-1, and rejects kid 'other'` (this is Review Focus 2).
  - `allowMissingTokenUse: "false" fails boot`, plus `allowInsecureJwksUrl: "true" fails boot`, plus `1` and `null` for both. `undefined`, `true` and `false` are accepted.
  - `a keyStore whose getVerificationKeys rejects at request time: 401 and one Logger.warn naming KeyResolutionError; a second failure within 30 s does not log again; no token or key material in the log`.
  - `a remote JWKS outage is not double-logged by the verifier` (`JwksUnavailable` already reaches `onRefreshError`).
  - `client passes allowInsecureJwksUrl through to RemoteJwks` (the existing http e2e must still work).

- [ ] **Step 2: Run** `pnpm --filter @mik3dev/nestjs-auth test`. Expected: the new cases FAIL.

- [ ] **Step 3: Implement.**
  - `global: true` on both modules. Ponytail comment: matches the old Passport behaviour, where strategies were global.
  - Boolean options validated as `undefined | boolean` and branched with `=== true`.
  - `TokenVerifier` takes a `Logger`. On a `TokenError` whose cause name is `KeyResolutionError`, it logs `Key resolution failed` at warn, at most once per 30 s. It logs nothing else.
  - `package.json` dependency `"@mik3dev/auth-crypto": "workspace:*"`; then `pnpm install`.

- [ ] **Step 4: Update the docs.**
  - nestjs-auth README:
    - the modules are global;
    - fix the Entra/third-party advice: local `keys` with each provider key's `kid`;
    - the custom `KeyStore` must be cheap and cached;
    - the new exports;
    - known limitations: no emergency revoke in `MemoryKeyStore` (restart, or use `StaticKeyStore`), and the `typ` check and per-token audience are planned for phase 3.
  - auth-crypto README: `kid` option and `allowInsecureUrl`.
  - CLAUDE.md:
    - `pnpm build` builds both packages;
    - `check:package` for both;
    - modules are global.

- [ ] **Step 5: Run the full pipeline.**

  ```bash
  pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test && pnpm build \
    && pnpm --filter @mik3dev/auth-crypto check:package && pnpm --filter @mik3dev/nestjs-auth check:package \
    && pnpm test:compat && pnpm audit --prod --audit-level high
  ```

  Expected: all green.

- [ ] **Step 6: Commit.** `fix(nestjs-auth): global modules, strict boolean options, logged key-store outages`, then `docs: phase 2.5 hardening`.

---

## Rulings made while planning

- **`global: true` without an `isGlobal` toggle.** Passport strategies were process-global, so this restores the old reach. Cost: a non-global layout is impossible; add an option if someone asks.
- **Outage logging is throttled to once per 30 s.** An attacker can send tokens during a store outage, and unthrottled logging would let them flood the logs. Cost: some outage lines are coalesced.
- **Deferred to phase 3:** the `typ` check (`at+jwt`), per-token audience, and `iat`/`maxTokenAge` limits. **Deferred to the backlog:** `MemoryKeyStore.revoke`, Symbol DI tokens, the `setTimeout(0)` test style, exporting `InvalidOptionsError`, and the local-key alg-outside-`algorithms` boot warning.
