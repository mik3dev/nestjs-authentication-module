# Phase 3 design — Tokens

- **Date:** 2026-12-13
- **Status:** Draft, pending approval
- **Parent spec:** `docs/specs/2026-12-13-revamp-design.md` §6.2, §6.3, §9 item 3
- **Branch:** `feat/phase3-tokens` (from `main` 34505a7)

## 1. Intent

The issuer currently signs two JWTs (access and refresh) and tells them apart by a `token_use` claim. Phase 3 replaces that with the token model the parent spec settled on:

- access tokens carry RFC 9068 `typ: at+jwt`;
- refresh tokens are opaque, stored hashed, rotated on every use, and a reused one revokes its whole family;
- one issuance entry point, `issueSession`, records how the user authenticated (`amr`, RFC 8176). OTP, passkeys and OAuth will plug into it later without touching the core.

Why: security-first open-source portfolio library. A stolen refresh token must be detectable and revocable, and refresh/access confusion must be structurally impossible, not just a claim check.

## 2. Goals, non-goals, anti-goals

**Goals**
- `typ` separation: the issuer and the client guard require `at+jwt` by default.
- Opaque refresh tokens with rotation, reuse detection (family revocation), logout and "log out everywhere".
- Optional access-token revocation by `jti` (deny-list).
- `AuthenticationService.issueSession` / `refreshSession` / `revokeSession` / `revokeAllSessions`.
- Store ports with in-memory implementations.

**Non-goals (this phase)**
- Redis or database adapters (roadmap; the app can implement the ports).
- `@RequireAmr`, `@Roles`, `@Scopes`, global guard, cookie extractor (phase 4).
- Reuse grace window for concurrent refreshes (see §7).
- OAuth AS features: `client_id`, token endpoint, introspection.
- Boot validation and single async factory: already done in phases 1.5 and 2. The parent spec's phase 3 list included them.

**Anti-goals** (failure even if it "works")
- A refresh token usable as a bearer access token, or the reverse.
- Raw refresh tokens at rest, in logs, or in error messages.
- A non-atomic consume, so that two concurrent uses of the same refresh token both succeed.
- Distinct errors that let a caller tell "unknown", "expired", "reused" and "revoked" apart. All are the same 401.

## 3. Approaches (refresh flow)

| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | `authService.refreshSession(token)` validates, consumes, rotates and returns a new session in one call against the store | Atomic and simple. The app writes its own refresh controller (a few lines, shown in the README) |
| B | Keep `JwtRefreshGuard`: it validates the opaque token into `request.user`, then the controller issues | More "Nest-like", but splits consume from issue, so reuse detection and atomicity become fragile |

The user picked A. `JwtRefreshGuard`, `REFRESH_TOKEN_VERIFIER` and the body-field extractor are removed.

## 4. Decided design

### 4.1 auth-crypto
- `SignOptions` gains `typ` (header value; default stays `JWT` for direct callers) and `jwtId`.
- `verifyJwt` gains a `typ` rule: either one required value (strict, uses jose's `typ` check), or an accepted set that may include "absent". jose's check takes a single value, so the set form compares the protected header itself. Comparison is case-insensitive and ignores an `application/` prefix (RFC 8725 §3.11, same as jose). The exact option shape is left to the builder.
- No refresh-token code in auth-crypto. It stays JOSE-only.

### 4.2 Access token
- Header: `alg`, `kid`, `typ: at+jwt`.
- Claims: `iss`, `aud`, `sub`, `iat`, `exp`, `jti` (random UUID, `crypto.randomUUID`), `amr` (non-empty string array), `auth_time` (seconds), optional `scope` (space-delimited string; a `string[]` input is joined), optional `roles` (string array), and caller `claims`.
- Caller `claims` cannot override any of the above, nor `nbf`. Reserved names are stripped, as `RESERVED_CLAIMS` does today.
- `token_use` is removed everywhere (claim, `TokenUse`, `TokenUseRule`).
- Verification by the issuer's `JwtAuthGuard` requires `typ: at+jwt`, plus `sub`, `exp`, `iat` and `jti`.
- `JwtClientAuthGuard` applies the same rules to `at+jwt` tokens. A token accepted only through `allowGenericTyp` (`typ` `JWT` or absent) needs `sub` + `exp`, as today. If it has no `jti`, the deny-list check is skipped: our `revokeAccessToken` cannot have revoked a third-party token anyway.

### 4.3 Refresh token
- Value: 32 random bytes (`crypto.randomBytes`), base64url, no structure. The app never needs to parse it.
- At rest: only `SHA-256(token)` (hex). A high-entropy token needs no slow hash or pepper.
- A **family** is one login. The first refresh token comes from `issueSession`; each `refreshSession` consumes the presented token and issues its successor in the same family.
- Expiry: each refresh token expires `refreshTokenExpiresIn` after it is issued (sliding). Optional `sessionMaxAge` caps the family's total lifetime from `issueSession` (absolute). Default: no cap. Validated like the other lifetimes.
- The family carries the session data: `subject`, `amr`, `authTime`, `scope`, `roles`, `claims`. `refreshSession` re-issues the access token from it. `auth_time` stays the original login time.
- Session data is frozen at login. A role or scope change takes effect only after a re-login. To force one, call `revokeAllSessions(subject)`. No claims-refresh hook in this phase; this is documented.
- `refreshSession` fails closed. It first fetches the active signing key, so that a key-store outage burns nothing. Then it consumes the presented token, signs the access token, and saves the successor. If signing or `save` fails after `consume`, the presented token stays consumed and the user must log in again. A two-phase store port is not worth it for this rare case.
- Access tokens outlive logout until their `exp` (short TTL, default 15 min). This is the documented window. `revokeSession` and `revokeAllSessions` revoke refresh families only. An app that needs immediate cut-off calls `revokeAccessToken(request.user)` on the current token and configures a `revocationStore`.

### 4.4 `RefreshTokenStore` port (nestjs-auth)
```ts
interface RefreshTokenStore {
  /** Persist a new token record (hash, familyId, expiresAt) and, for a new family, its session data. */
  save(record: RefreshTokenRecord): Promise<void>;
  /**
   * Atomically mark the token consumed and return its record.
   * Returns { status: 'reused', familyId } if it was already consumed,
   * and { status: 'invalid' } if it is unknown, expired or its family is revoked.
   */
  consume(tokenHash: string, now: number): Promise<ConsumeResult>;
  revokeFamily(familyId: string): Promise<void>;
  revokeSubject(subject: string): Promise<void>;
}
```
- Time values in both ports are epoch **milliseconds** (`Date.now()`), not JWT seconds. The service converts `exp`. The memory stores and the service take an internal injectable clock for tests; there is no public clock option.
- `revokeSubject` revokes the families that exist at call time; a later login works normally. A login that runs concurrently with the call may survive it. Adapters need not lock against that.
- The atomicity of `consume` is the store's contract, documented on the interface. A DB adapter does it with a conditional update.
- Consumed records are kept until they expire, so that a reuse can be detected. `MemoryRefreshTokenStore` drops expired records lazily, on access.
- The record and result type shapes are left to the builder. They must not hold the raw token.

### 4.5 `TokenRevocationStore` port (optional)
```ts
interface TokenRevocationStore {
  revoke(jti: string, expiresAt: number): Promise<void>;
  isRevoked(jti: string): Promise<boolean>;
}
```
- `MemoryTokenRevocationStore` drops an entry after its `expiresAt`.
- Optional on both modules (`revocationStore`). When it is set, the guard checks `jti` after the signature and claims pass. A store error is a 401 (fail closed) and is logged with the same throttled fixed-message warn as a key-resolution failure.

### 4.6 `AuthenticationService` API
- `issueSession(subject, { amr, authTime?, scope?, roles?, claims? }) → Session`
- `refreshSession(refreshToken) → Session`. On reuse it revokes the family and then throws.
- `revokeSession(refreshToken) → void`: logout, revokes the family. Unknown, expired or malformed tokens are a silent no-op, so the call is not an oracle.
- `revokeAllSessions(subject) → void`: e.g. after a password change.
- `revokeAccessToken(payload) → void`: takes a verified payload (`jti` + `exp`). Throws if no `revocationStore` is configured.
- `Session = { accessToken, refreshToken, tokenType: 'Bearer', expiresIn /* access, seconds */, refreshExpiresIn /* seconds */ }`
- Every refresh failure (unknown, expired, reused, revoked, malformed) is `UnauthorizedException('Unauthorized')`.
- Input validation: `subject` is a non-empty string; `amr` is a non-empty array of non-empty strings; `scope` and `roles` entries are non-empty strings. An invalid input throws a plain `Error` (programmer error, not 401).
- `signAccessToken` and `signRefreshToken` are removed.

### 4.7 Module options
- Issuer: adds `refreshTokenStore?` (default `MemoryRefreshTokenStore`, with a boot warn that it is single-process), `revocationStore?` and `sessionMaxAge?`. Store options are validated as objects with the required methods.
- Client: `allowMissingTokenUse` is replaced by `allowGenericTyp?: boolean` (accept `typ` `JWT` or absent, besides `at+jwt`, for third-party issuers). Validated strictly as boolean. Adds `revocationStore?`.
- Breaking changes, acceptable in alpha. Listed in both READMEs.

### 4.8 Tests the phase must have (from parent spec §7, scoped)
- Integration (real Nest + supertest): login, refresh and use the new access token; reuse of a rotated refresh token revokes the family (the successor fails too); refresh token sent as Bearer gets 401; access token sent to `refreshSession` gets 401; logout; `revokeAllSessions`; jti revocation; client with and without `allowGenericTyp` against a `typ: JWT` token.
- Memory stores: concurrent `consume` of the same hash, where exactly one call wins and the others see `reused`; expiry pruning.
- Compat apps (Nest 11/12): the shared fixture moves to `issueSession` / `refreshSession`.

## 5. Constraints
- Same as previous phases: Node `>=22.12`, Nest `^11 || ^12`, jose is the only crypto dependency, no new runtime dependencies (stdlib `node:crypto` for random bytes, SHA-256 and UUID), 80% coverage, pnpm security settings.
- Never log or return token values, hashes, or claims.

## 6. Left to the builder
- File layout inside `nestjs-auth/src` (suggested: `sessions/` for the stores and session logic).
- Exact shapes of `RefreshTokenRecord`, `ConsumeResult` and the `verifyJwt` `typ` option.
- Whether `issueSession` options and `Session` get named exported types (they should be exported).
- README examples for the refresh and logout controllers.

## 7. Calls I made (for review)
1. Refresh store ports live in nestjs-auth, not auth-crypto: they are session logic, not JOSE.
2. SHA-256 for refresh token hashes: 256-bit random input makes slow hashing pointless.
3. Sliding refresh expiry plus optional absolute `sessionMaxAge`, default no cap.
4. Strict reuse detection, no grace window: two tabs refreshing at once will log the user out. A grace window adds state and weakens detection, so it waits for real demand.
5. No `nbf` and no `client_id` in access tokens: `nbf` would equal `iat`, and we are not an OAuth AS.
6. `allowGenericTyp` replaces `allowMissingTokenUse`, so third-party issuers keep working on the client.
7. A default memory refresh store, with a boot warning, so the module still works out of the box.
8. `revokeSession` on an unknown token is a silent no-op.
9. Logout does not kill already-issued access tokens. That is the documented window, with an opt-in cut-off via `revokeAccessToken` + `revocationStore`.
10. `refreshSession` fails closed: a failure after `consume` forces a re-login rather than adding a two-phase store port.
11. Client tokens accepted through `allowGenericTyp` without a `jti` skip the deny-list check.
12. Port time values are epoch milliseconds.
