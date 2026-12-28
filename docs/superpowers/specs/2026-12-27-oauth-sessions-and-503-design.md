# Sessions for several clients and APIs, and 503 during an outage: design

Date: 2026-12-27. Status: approved by the owner on 2026-12-28 (PR #59), with option A below.
Issues: [#48](https://github.com/mik3dev/nestjs-authentication-module/issues/48),
[#49](https://github.com/mik3dev/nestjs-authentication-module/issues/49) and point 3 of
[#53](https://github.com/mik3dev/nestjs-authentication-module/issues/53).

## Why

The library works well for one app that talks to one API. An OAuth 2.1 server built on top of it serves many
apps (clients) and many APIs, and had to work around the library: one `AuthenticationService` per API, decoding
its own tokens to learn their id, signing by hand when there is no refresh token, and reading the refresh token
store itself before each refresh.

Two of these are security problems, not only extra work:

- **A refresh token is used up before anyone asks who presents it.** If another client presents it, the owner's
  next refresh looks like a replay and the owner is logged out.
- **`client_id` and `sid` disappear in silence.** Since `1.0.0-alpha.4` they are reserved names, dropped from
  `claims` without an error. An app that finds the sessions of a login by `sid` finds none, so its logout stops
  ending them and nobody is told.

It has to be settled now because it changes the contract of `RefreshTokenStore`, which apps implement and which
`1.0.0` freezes.

## Goals

1. An OAuth server can issue, refresh and revoke through the library alone, for any number of clients and APIs.
2. A client can never use up, or end, a session of another client.
3. A mistake in an app or in a custom store shows up when it compiles, at boot or on the first call, and not in
   production weeks later.
4. While the server cannot check tokens, apps are told "try later" and not "your token is no good".
5. An app with a single client keeps its calls as they are, unless it puts reserved names in `claims`. A custom
   store needs a small change: `find`, and the client of a used token.

## Non-goals

These can all be added later without a breaking change:

- narrowing the scope, or changing the audience, on refresh (both are frozen at login, like the roles);
- library methods to revoke by login or by client, and passing a transaction through the service;
- a grace period for a client that lost the answer to its refresh;
- an event for `issueAccessToken`, client ids in events, and a `Retry-After` header.

Not part of this work: #50 (two signing algorithms), which only needs documentation, and what is left of #54.

## What must not happen

- A check that looks enabled and does nothing, as with an old store that ignores a new parameter.
- A protected route that answers anything but a refusal while the keys cannot be read.

## Approaches

The open choice was how to check the client before the refresh token is used up.

| | How | Trade-off |
|---|---|---|
| **A. Read, compare, then consume** (picked) | The store gains `find`. The service reads the token, compares the client, and only then consumes it | One more read per refresh |
| B. Condition inside `consume` | `consume(hash, now, { clientId })`, checked in the same atomic step | A store written before it compiles, ignores the condition and says nothing. Every new check changes the store again |
| C. Leave it to the app | Document that the app reads its own store first | Every app has to remember a security check |

The owner picked A. Reading first is safe because the client of a token never changes, so there is nothing to
race with. A store without `find` fails at boot. Later checks (scope, key binding) go in the service and do not
touch the store.

## Part 1: 503 while tokens cannot be checked

Today a guard answers 401 when it cannot read the keys or the revocation list. Clients take a 401 as "this token
is no good" and send the user to log in again, so an outage becomes a wave of logins.

| Situation | Today | New |
|---|---|---|
| The key store throws, or returns an empty list | 401 | **503** |
| No usable JWKS: first fetch failed, still in its cooldown, or cached set too old | 401 | **503** |
| `revocationStore.isRevoked` throws | 401 | **503** |
| No token, bad signature, expired, wrong audience, `alg` not allowed, no `kid` with a JWKS | 401 | 401 |
| Unknown `kid` while a usable JWKS is cached | 401 | 401 |

A signature cannot be checked without its key, so during an outage of the keys a forged or expired token gets the
503 too, as long as its header names an allowed `alg` (and a `kid`, with a JWKS). It is refused either way, and is a
401 again once the keys can be read.

- **`auth-crypto`:** a new exported `KeysUnavailableError`, message `Verification keys unavailable`, thrown by
  `verifyJwt` and by `RemoteJwks`. It is **not** a `TokenError`: the token was not checked and may be good. Its
  `cause` is still only `{ name }`, with the two names used today (`KeyResolutionError`, `JwksUnavailable`).
- **Custom `KeyResolver`:** throw `TokenError` when no key matches. Any other error means that the keys could not
  be read. This is a new rule for whoever writes one, and goes in its TSDoc.
- **Guards:** `ServiceUnavailableException('Service Unavailable')`, without `WWW-Authenticate`. On socket.io,
  `WsException('Service Unavailable')`. On GraphQL the exception reaches the driver like the other two.
- **Unchanged:** the request is refused either way; the warnings `Key resolution failed` and
  `Revocation check failed`, at most one every 30 s; the 30 s JWKS cooldown; `refreshSession`, where store and
  key-store errors already propagate.

## Part 2: sessions for several clients and APIs

### Issuing

```ts
const s = await auth.issueSession(userId, {
  amr: ['pwd'],
  clientId: 'app-1',              // claim `client_id`
  audience: 'https://api-1',      // claim `aud`; default: the module's `audience`
  loginId: login.id,              // claim `sid`
});
```

- The three options are optional, and each is a non-empty string. Anything else is a plain `Error`, as with the
  other options: `invalid clientId`, `invalid audience`, `invalid loginId`.
- They are kept in `SessionData` under the same names, and every refresh repeats them. The default audience is not
  stored, so changing the module's `audience` still takes effect on the next refresh.
- **`audience`** is one value. The issuer's own guard still accepts only the module's `audience`, so a token for
  another API is refused there, as it should be. An app that lets a client ask for an audience has to check it
  against its own list first; the docs say so.
- **`loginId`** is the login that several apps share (single sign-on). It is not `sessionId`, which is one app's
  chain of refresh tokens. Without `loginId` there is no `sid` claim.

### What comes back

`Session` gains four fields, for `issueSession` and `refreshSession` alike:

| Field | What it is |
|---|---|
| `sessionId` | The refresh family. The same value as in `onAuthEvent` and as `familyId` in the store |
| `jti`, `exp` | Of the access token, `exp` in epoch seconds: `revokeAccessToken({ jti: s.jti, exp: s.exp })` |
| `scope?` | The scope of the token as a string, which an OAuth token response has to be able to repeat |

### An access token alone

```ts
const t = await auth.issueAccessToken('app-1', { clientId: 'app-1', scope: 'reports:read' });
```

- For machine-to-machine access (`client_credentials`) and for apps with refresh turned off. Nothing is stored.
- It takes the options of `issueSession`, with `amr` optional. Without `amr`, the token has no `amr`, and has
  `auth_time` only when `authTimeSec` is given: nobody logged in.
- It returns `{ accessToken, tokenType, expiresIn, jti, exp, scope? }`. `Session` is this plus the refresh part.
- It lives `accessTokenExpiresIn`. `sessionMaxAge` does not apply, since there is no session.
- The docs warn that when the subject is a client id, it must not be able to equal a user id.

### Reserved names in `claims`

`issueSession` and `issueAccessToken` throw instead of dropping them: `claim "sid" is reserved: use the loginId
option`, or `claim "nbf" is reserved` when no option sets it. Sessions already stored are still filtered in
silence on refresh, where an error would come after the token is used up.

### Checking the client

```ts
await auth.refreshSession(token, { clientId });
await auth.revokeSession(token, { clientId });
```

**Refresh, with a token not used yet.** The client presented must be the one that the session was issued to. No
client on both sides also matches, so single-client apps keep calling `refreshSession(token)`. Everything else is
a mismatch: another client, a session with a client refreshed without one, or the reverse. Forgetting the check in
an app therefore fails on the first refresh, and a request without its `client_id` cannot skip it.

A mismatch is the same `401 Unauthorized` as any other failure. The token is not used up, the session stays alive,
no event is emitted, and `Refresh refused: client mismatch` is logged at warn, at most once every 30 s and without
ids. `clientId` comes from a request, so a value that is not a string is a mismatch and never a 500.

**Refresh, with a used token.** This is how theft is detected, so here the doubt goes the other way. It is a
mismatch, and the session stays alive, only when the store names a client (a non-empty string) and it is not the
one presented. In any other case it is a replay and ends the session, as today: the same client, a session without
a client, or a store that answers `undefined`, `null` or nothing.

**Revoke.** With the second argument, the same comparison applies, and a mismatch does nothing, as with an unknown
token. Without it, whoever holds the token can end the session, as today: a logout that forgot the client and
silently did nothing would be worse.

### The store contract

```ts
interface RefreshTokenStore {
  save(record): Promise<void>;
  /** What `consume` would answer now, without changing anything. */
  find(tokenHash: string, now: number): Promise<ConsumeResult>;   // new
  consume(tokenHash: string, now: number): Promise<ConsumeResult>;
  revokeFamily(familyId): Promise<void>;
  revokeSubject(subject): Promise<void>;
}
```

- **Order in `refreshSession`:** signing key, `find`, compare, `consume`, and from there as today. `consume` is
  still the only step that decides, and still has to be atomic. If `find` throws, the token is not used up.
- **`find` changes nothing**, not even the time of last use of a used token. It reads from the primary. When it
  misses a token, `consume` still runs and its answer is compared too, so a store whose `find` does not report used
  tokens keeps replay detection. The price: another client can then use up a token that `find` missed.
- **`reused` gains `clientId: string | undefined`**, a required key, so that a store that forgets it does not
  compile.
- **`SessionData` gains `clientId`, `audience` and `loginId`, also as required keys** (`string | undefined`). A
  store that rebuilds the session field by field stops compiling. With optional keys it would lose `audience` in
  silence, and the next refresh would turn a token for another API into one for the issuer's own API.
- **`session` is stored whole**, as one JSON value, because later minor versions may add fields to it. Columns next
  to it, for queries, are fine. A field that is missing or `null` when it is read counts as not given.
- **Limit:** the compiler does not see a store in plain JavaScript or behind a cast. If it loses `clientId`, the
  first refresh fails. If it loses only `audience` or `loginId`, nothing fails: the contract tests are what finds
  it, and the docs tell store authors to run them.
- A store without `find` fails at boot: `refreshTokenStore must expose save(), find(), consume(), revokeFamily()
  and revokeSubject()`.

### Ending the sessions of a login or of a client

This stays in the app's store, because it usually has to be in the same transaction as another change ("disable
the user" and "end their sessions"). The library now provides what was missing: `clientId` and `loginId` in the
session. The docs show the pattern with SQL:

- columns `client_id` and `login_id`, filled in `save` and **kept when the token is used**, so that a refresh in
  progress is also caught;
- a method of the app's store that marks those families as revoked and accepts the transaction's connection;
- two limits: `onAuthEvent` does not see these revocations, and access tokens already issued live until `exp`.

## Upgrade notes

- Custom stores add `find`, return `clientId` for a used token, and keep the three new fields of the session.
  Sessions already stored keep working when the app does not use clients.
- `issueSession` with a reserved name in `claims` now throws. An app that spreads a whole user object there
  (`claims: { ...user }`, with a `roles` or `sub` in it) has to pick the fields it wants.
- Sessions that carry `client_id` or `sid` inside `claims` (possible up to `1.0.0-alpha.3`) are not migrated. Once
  the app passes `clientId`, those users log in again.
- Code that relied on 401 during an outage, or on `TokenError` from `verifyJwt` for it, now sees 503 and
  `KeysUnavailableError`.

## Delivery

Two pull requests, each with a changeset, both in `1.0.0-alpha.5`:

1. **503** (`auth-crypto`, the guards, the examples that expect a 401 during an outage).
2. **Sessions** (`nestjs-auth`, the example Postgres store and its contract tests).

Each one updates the READMEs, the agent skill, `CLAUDE.md` and section 15 of
`docs/specs/2026-12-13-revamp-design.md`. #48 and #53 close with them. #49 closes with the second one, whose docs
answer its points 2 and 3.

These have to be proved by tests, besides the usual ones:

- after a mismatch the owner still refreshes, with a live token and with a used one presented by someone else;
- a request value such as `['app-1']`, `{}`, `''` or `undefined` never passes for the client of a session, and never
  gives a 500;
- a replay still ends the session when the store answers `reused` with a `clientId` that is missing, `undefined`,
  `null` or `''`, with and without a client in the call;
- a session with the three new fields comes back from the store unchanged, and a used token brings back its
  `clientId` (in `store.contract.ts`);
- `find` answers the same as `consume` in every state of a token, and changes nothing (in `store.contract.ts`, for
  the memory and Postgres stores);
- every row of the 503 table, and a request without a token during an outage is still a 401 with its challenge.

After `1.0.0-alpha.5` is published, the OAuth server that reported the issues moves to it before `1.0.0` is
frozen. If a workaround is still needed there, this design missed something.

## Left to the builder

- How the service is split into files, and the names of internal helpers.
- Names of the new exported types. Suggested: `IssueAccessTokenOptions`, `IssuedAccessToken`,
  `ClientCheckOptions`.
- Typing `client_id` and `sid` as optional strings in `JwtPayload`.
- How the example's Postgres schema adds its column to a database that already exists.
