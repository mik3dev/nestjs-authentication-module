# 503 While Tokens Cannot Be Checked: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Guards answer 503 instead of 401 when the keys or the revocation list cannot be read.

**Architecture:** `auth-crypto` gets its own error for "the keys could not be read", which is not a `TokenError`. `TokenVerifier` turns it, and a failing revocation store, into Nest's `ServiceUnavailableException`. The guard needs no change (its challenge is only for 401); the socket.io mapping gains one case.

**Tech Stack:** TypeScript 6, jose, NestJS 11 and 12, Vitest.

**Spec:** `docs/superpowers/specs/2026-12-27-oauth-sessions-and-503-design.md`, part 1. Part 2 (sessions) is the next pull request and gets its own plan.

## Global Constraints

- The request is refused in every case. Nothing in this change may let a request through.
- `KeysUnavailableError`: message `Verification keys unavailable`; not a subclass of `TokenError`; `cause` is only `{ name }`, `KeyResolutionError` or `JwksUnavailable`.
- HTTP: `ServiceUnavailableException('Service Unavailable')`, no `WWW-Authenticate`. socket.io: `WsException('Service Unavailable')`.
- Warnings unchanged: `Key resolution failed` and `Revocation check failed`, at most one every 30 s, without details. `JwksUnavailable` is not logged by the verifier (`onRefreshError` already reports it).
- The JWKS cooldown stays at 30 s. No `Retry-After`.
- No error, log or response carries a token, a claim, a URL or the text of the original error.

## Review Focus

1. A bad token during an outage (no `kid`, `alg: none`, not a JWT): 401, and no JWKS fetch. Task 1 and 2.
2. No token during an outage: 401 with its `Bearer realm="api"` challenge. Task 2.
3. A custom `KeyStore` that returns `undefined` or an empty list instead of throwing: 503, not 401 or 500. Task 2.
4. A custom resolver or key store that throws `KeysUnavailableError` itself: only the two fixed cause names reach the caller, and the guard still logs the outage. Task 1 and 2.
5. Recovery: the same token is accepted again once the keys can be read. Task 2 (key store) and the resource-api example (JWKS). Task 3.

---

### Task 1: `KeysUnavailableError` in auth-crypto

**Files:**
- Modify: `packages/auth-crypto/src/errors.ts`, `jwt.ts`, `remote-jwks.ts`, `index.ts`
- Test: `packages/auth-crypto/src/jwt.spec.ts`, `remote-jwks.spec.ts`, `public-api.spec.ts`

**Interfaces:**
- Produces: `class KeysUnavailableError extends Error { constructor(options?: { cause?: unknown }) }`, exported from `@mik3dev/auth-crypto`; thrown by `verifyJwt` and by `RemoteJwks#resolver`.

- [x] **Step 1: Write the failing tests**
  - `jwt.spec.ts`, replacing "a resolver that throws a plain Error yields TokenError cause KeyResolutionError": the error is a `KeysUnavailableError`, not a `TokenError`, `message` is `Verification keys unavailable`, `cause` equals `{ name: 'KeyResolutionError' }`, and `inspect(err, { depth: 6 })` does not contain `secret-detail`.
  - `jwt.spec.ts`, new: a resolver that throws `new KeysUnavailableError({ cause: { name: 'JwksUnavailable', payload: 'secret-detail' } })` gives a `KeysUnavailableError` with `cause` equal to `{ name: 'JwksUnavailable' }`; any other name, or no cause, becomes `KeyResolutionError`.
  - `jwt.spec.ts`, "a resolver TokenError keeps its own cause name": use the name `UnknownKid`; it stays a `TokenError`.
  - `jwt.spec.ts`, new: with a resolver that always throws `new Error('down')`, a token that is not a JWT (`'a.b.c'`) and one with `alg: 'none'` are `TokenError`, and the resolver is not called.
  - `remote-jwks.spec.ts`, "cold failure rejects with ... cause JwksUnavailable": `KeysUnavailableError`, not `TokenError`. New: during a cold failure, a header without `kid` and one with `alg: 'HS256'` are `TokenError` and `fetch` is not called.
  - `public-api.spec.ts`: add `KeysUnavailableError` to the list.
- [x] **Step 2: Run them and see them fail:** `npx vitest run jwt.spec remote-jwks public-api` in `packages/auth-crypto`.
- [x] **Step 3: Implement.** `jwksUnavailable()` returns the new error. In `verifyJwt`, the key callback lets `TokenError` and `KeysUnavailableError` pass and wraps the rest in `KeysUnavailableError`; the outer `catch` rethrows a `KeysUnavailableError` with a sanitized cause. TSDoc of `KeyResolver`: throw `TokenError` when no key matches; any other error means that the keys could not be read.
- [x] **Step 4: Run the package's tests and typecheck.** All pass.

### Task 2: 503 in the guards

**Files:**
- Modify: `packages/nestjs-auth/src/verification/token-verifier.ts`, `packages/nestjs-auth/src/guards/ws-exception.ts`
- Test: `authentication-client.module.spec.ts`, `authentication.module.spec.ts`, `auth.integration.spec.ts`, `guards/guards.spec.ts`, `guards/ws-denials.spec.ts` (all in `packages/nestjs-auth/src`)

**Interfaces:**
- Consumes: `KeysUnavailableError` from Task 1.
- Produces: `TokenVerifier.verify` rejects with `ServiceUnavailableException('Service Unavailable')` for the outage cases; everything else is still `UnauthorizedException('Unauthorized')`.

- [x] **Step 1: Write the failing tests**
  - The five existing outage tests (unreachable JWKS, not double-logged, key store rejects, `unreachable jwksUrl`, revocation store error) expect 503 and keep every assertion on logs.
  - `auth.integration.spec.ts`, over HTTP with an unreachable `jwksUrl`: status 503, no `www-authenticate` header, `message` is `Service Unavailable`; a second request inside the cooldown is 503 too; a request without a token is 401 with `Bearer realm="api"`; a token that is not a JWT is 401 with `error="invalid_token"`.
  - `authentication.module.spec.ts`: a `KeyStore` whose `getVerificationKeys` resolves to `undefined` after boot gives 503.
  - `guards/ws-denials.spec.ts`: `ServiceUnavailableException` becomes `WsException('Service Unavailable')`, and stays the HTTP exception without `@nestjs/websockets`.
- [x] **Step 2: Run them and see them fail** with 401 where 503 is expected.
- [x] **Step 3: Implement** both files.
- [x] **Step 4: Run the package's tests and typecheck.** All pass.

### Task 3: Examples, documents, changeset

**Files:**
- Modify: `examples/resource-api/src/notes/notes.controller.spec.ts` (the three 401 of the unreachable JWKS become 503)
- Modify: `packages/auth-crypto/README.md`, `packages/nestjs-auth/README.md`, `skills/nestjs-auth/references/{issuer,resource-server,keys-and-rotation,routes-and-guards,troubleshooting}.md`, `CLAUDE.md`, `docs/specs/2026-12-13-revamp-design.md` §15
- Create: `.changeset/outage-503.md` (`auth-crypto` and `nestjs-auth`, patch)

- [x] **Step 1: Update the example's test, build, and run `pnpm test:examples`.**
- [x] **Step 2: Update the documents.** Every sentence that promises 401 for an outage says 503; the README's breaking changes since `1.0.0-alpha.4` get one entry; `troubleshooting.md` gets a short "Unexpected 503" next to its 401 list.
- [x] **Step 3: Check that none is left:** `grep -rnE "401" README.md packages/*/README.md skills CLAUDE.md` near `outage|throws|cold-start|Key resolution|Revocation check` finds nothing about an outage.
- [x] **Step 4: Full verification, independent review, commit, pull request.** Deliberate errors in the new branches (treat the outage as 401, let the raw cause through, drop the ws case, log `JwksUnavailable`) have to be caught by a test.
