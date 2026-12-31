# auth-server (issuer)

Nest 12 app that issues sessions with `AuthenticationModule`, seals its secrets with `EnvelopeModule`, hashes passwords with `PasswordModule`, and serves the JWKS. Setup, Postgres and production notes: [../README.md](../README.md). Run `pnpm build` first.

## What it shows

| Feature | File |
|---|---|
| Module wiring (envelope → password → authentication, throttler, cookie extractor + CSRF, `validateUser`) | `src/app.module.ts` |
| App bootstrap: `ValidationPipe` (whitelist, forbid unknown, constant errors), JSON-only 10 kb body cap | `src/create-app.ts`, `src/http-errors.ts` |
| Env config, validated at boot (errors name the variable, never the value) | `src/config.ts` |
| `SealedKeyStore`: custom `KeyStore`, sealed active + next Ed25519 keys, `rotate()` | `src/keys/sealed-key-store.ts` |
| Dev secrets generator (KEK, sealed keys, sealed pepper) | `src/dev-secrets.ts`, `scripts/dev-secrets.ts` |
| Signup (policy + hash), login (`verifyDummy` for unknown users, `verifyAndRehash`), `issueSession` | `src/auth/auth.service.ts` |
| Routes: signup, login, refresh, logout, logout-all, throttled | `src/auth/auth.controller.ts` |
| Full password queue → 503 | `src/password-busy.filter.ts` |
| Cookie login / logout (HttpOnly access cookie, CSRF) | `src/auth/cookie.controller.ts` |
| `@CurrentUser` | `src/auth/me.controller.ts` |
| `@Roles`, `@Scopes`, `@RequireAmr`, `@Public` | `src/demo/demo.controller.ts` |
| Admin: ban (+ revoke all sessions), key rotation | `src/admin/admin.controller.ts` |
| Memory vs Postgres stores (users, refresh tokens, revocation) | `src/storage/`, `src/users/` |
| Demo admin seed from env | `src/users/seed.ts` |

## Configuration

`dev:secrets` writes every **required** one (marked below). The rest are optional.

| Variable | Default | Notes |
|---|---|---|
| `KEK`, `KEK_ID`, `SIGNING_KEY_{ACTIVE,NEXT}_{KID,SEALED}`, `PEPPER_ID`, `PEPPER_SEALED` | required (written by `dev:secrets`) | sealed values + their KEK (dev-only layout) |
| `PORT` | `3000` | |
| `ISSUER` | required (written by `dev:secrets`: `http://localhost:3000`) | canonical origin; resource-api must match |
| `AUDIENCE` | required (written by `dev:secrets`: `example-api`) | resource-api must match |
| `WEB_ORIGIN` | required (written by `dev:secrets`: `http://localhost:5173`) | the only allowed `Origin` for cookie-authenticated unsafe requests |
| `ACCESS_TTL_SEC` / `REFRESH_TTL_SEC` | `300` / `86400` | keep the access TTL short (see ban below); the refresh TTL slides on each refresh |
| `SESSION_MAX_AGE_SEC` | `604800` (7 days) | absolute session cap (`sessionMaxAge`): no refresh extends a session past it, and no access token outlives it. Roles / scopes are frozen at login, so this also bounds how long a forgotten `revokeAllSessions` matters |
| `LOGIN_LIMIT` / `LOGIN_TTL_MS` | `5` / `60000` | per-IP throttle budget |
| `LOGIN_ACCOUNT_LIMIT` / `LOGIN_ACCOUNT_TTL_MS` | `10` / `900000` | per-account (normalized email) login budget, shared by `login` and `login-cookie` |
| `ROTATE_MIN_INTERVAL_SEC` | `900` | minimum time between two `POST /admin/keys/rotate` (429 inside it) |
| `HIBP` | off | `1` enables the Pwned Passwords check on signup (fail-open) |
| `DATABASE_URL` | unset = memory | Postgres (owner of the schema; migrated at boot) |
| `RESOURCE_API_DB_ROLE` / `RESOURCE_API_DB_PASSWORD` | unset | with `DATABASE_URL`: the migration grants this role `SELECT` on `revoked_jtis` only (creates it when missing, sending only a SCRAM-SHA-256 verifier of the password; refuses a role with superuser / CREATEROLE / CREATEDB / BYPASSRLS / REPLICATION or any membership). Without the password the role must exist (created out of band). resource-api connects as it |
| `ADMIN_EMAIL` + `ADMIN_PASSWORD` | unset | both or neither; creates an admin at boot if absent (the password must pass the policy) |

## Walkthrough

Auth-server on :3000, resource-api on :3001 (see the root README). Variables keep tokens out of the commands; `jq` is used to pick fields. Use a real password (the policy is length only, 15+ characters by default).

```bash
A=http://localhost:3000; R=http://localhost:3001; J='content-type: application/json'
EMAIL=ada@example.com; PW=$(openssl rand -hex 12)-Demo     # keep PW for the rest of the shell

# signup -> 201 {"id":"<uuid>"}.  A duplicate or a rejected password -> 400 {"message":"cannot sign up"} (same answer)
curl -s -i -X POST $A/auth/signup -H "$J" -d "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}"

# login -> 200 {"accessToken","refreshToken","tokenType":"Bearer","expiresIn":300,"refreshExpiresIn":86400}
SESS=$(curl -s -X POST $A/auth/login -H "$J" -d "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}")
AT=$(echo "$SESS" | jq -r .accessToken); RT=$(echo "$SESS" | jq -r .refreshToken)

# me -> 200 {"id","email","roles":[]}.  Without a token -> 401
curl -s $A/me -H "Authorization: Bearer $AT"

# refresh -> 200, a new session; the old refresh token is now consumed
NEW=$(curl -s -X POST $A/auth/refresh -H "$J" -d "{\"refreshToken\":\"$RT\"}")
# replaying the OLD refresh token -> 401 and the whole family is revoked (the successor stops working too)
curl -s -i -X POST $A/auth/refresh -H "$J" -d "{\"refreshToken\":\"$RT\"}"

# logout (needs a live session) -> 204; revokes the refresh token and the presented access token
SESS=$(curl -s -X POST $A/auth/login -H "$J" -d "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}")
AT=$(echo "$SESS" | jq -r .accessToken); RT=$(echo "$SESS" | jq -r .refreshToken)
curl -s -i -X POST $A/auth/logout -H "Authorization: Bearer $AT" -H "$J" -d "{\"refreshToken\":\"$RT\"}"
curl -s -o /dev/null -w '%{http_code}\n' $A/me -H "Authorization: Bearer $AT"     # 401
```

Authorization demo (a fresh user has no roles or scopes): `GET $A/demo/admin` (`@Roles('admin')`), `/demo/reports` (`@Scopes('reports:read')`) and `/demo/step-up` (`@RequireAmr('otp')`, which a password login never satisfies) answer **403** with a user token; `/demo/public` answers 200 with none. To see 200s, start the server with `ADMIN_EMAIL` / `ADMIN_PASSWORD` set (the admin has role `admin` and scope `reports:read`) and log in as it.

JWKS: `curl -i $A/.well-known/jwks.json` → 200, `Cache-Control: public, max-age=300`, `{"keys":[...]}` with two public Ed25519 keys (active and the pre-published `next`).

### Cookie login (browser flow)

```bash
W=http://localhost:5173        # WEB_ORIGIN
# 204 + Set-Cookie: __Host-access_token=...; HttpOnly; Secure; SameSite=Strict; Path=/ (access only, see notes)
curl -s -i -c jar -X POST $A/auth/login-cookie -H "$J" -d "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}"
curl -s -o /dev/null -w '%{http_code}\n' -b jar $A/me                                            # 200 (GET: no Origin needed)
curl -s -o /dev/null -w '%{http_code}\n' -b jar -X POST $A/auth/logout-all                       # 403 no Origin
curl -s -o /dev/null -w '%{http_code}\n' -b jar -X POST $A/auth/logout-all -H 'Origin: http://evil.example'   # 403
curl -s -o /dev/null -w '%{http_code}\n' -b jar -c jar -X POST $A/auth/logout-cookie -H "Origin: $W"          # 204, cookie cleared
rm jar
```

### Admin

Log in as the seeded admin and use its `AAT`:

```bash
curl -s -X POST $A/admin/keys/rotate -H "Authorization: Bearer $AAT"        # 200 {"active":"<kid>","next":"<kid>"}
curl -s -o /dev/null -w '%{http_code}\n' -X POST $A/admin/users/<id>/ban -H "Authorization: Bearer $AAT"   # 204
```

## Security notes

- **Throttling**: `login` and `login-cookie` share **one** per-IP budget (`LOGIN_LIMIT` per `LOGIN_TTL_MS`) and **one** per-account budget (`LOGIN_ACCOUNT_LIMIT` per `LOGIN_ACCOUNT_TTL_MS`, keyed by the normalized email, hashed). `signup` and `refresh` each have their own per-route per-IP budget of the `LOGIN_LIMIT` size. Over any budget: the same 429, and no route sends rate-limit headers (`X-RateLimit-*`, `Retry-After`), so nothing says which budget tripped or how much is left. The account budget bounds guessing one account from many IPs, at a cost: anyone can spend a victim's budget and block their password login for `LOGIN_ACCOUNT_TTL_MS` (keep it short; a real app adds CAPTCHA / step-up instead of a hard block). Behind a reverse proxy set `app.set('trust proxy', 1)` (the number of proxy hops in front of the app) or the proxy's address / CIDR (`app.set('trust proxy', '10.0.0.0/8')`), on the `NestExpressApplication` in `create-app.ts`. **Never `true`**: Express then takes the left-most `X-Forwarded-For` entry, which the client writes, so every request gets a fresh per-IP budget. Several instances need a shared throttler storage.
- **Validation and bodies**: JSON only, 10 kb cap (413), unknown fields rejected, and a `__proto__` / `constructor` / `prototype` key at any depth is refused by the parser itself (400). Bad input, including an unsupported `Content-Encoding` or charset (415), gets a constant `{"message":"invalid request"}`; nothing says which constraint failed and no request header is echoed. `X-Powered-By` is off.
- **Cookie flow is access-only**: the refresh token is never given to the browser (its unused session is revoked at once), so the cookie session ends when the access token expires. CSRF: an unsafe method (POST...) needs `Origin` equal to `WEB_ORIGIN` (or `Sec-Fetch-Site: same-origin`), else 403; GET / HEAD / OPTIONS are exempt. `/auth/logout-cookie` revokes the token and clears the cookie. The cookie is named `__Host-access_token` (browsers accept that prefix only with `Secure`, `Path=/` and no `Domain`, so a sibling subdomain cannot plant it) and is `Secure`; browsers (and curl) accept it on `localhost`.
- **Ban**: `validateUser` rejects a banned user's access token at once on auth-server, and ban revokes every refresh family (no new tokens). `resource-api` has no users DB, so it accepts an already-issued access token until `exp`: keep the access TTL short.
- **Revocation**: in memory this app has its own denylist, so a logged-out access token is rejected here only. With `DATABASE_URL` resource-api reads the same `revoked_jtis` table as its reader role (`RESOURCE_API_DB_ROLE`).
- **`/auth/logout`** revokes the presented refresh token without checking it belongs to the caller (holding it already grants its power).
- **Rotation**: `POST /admin/keys/rotate` moves next → active, active → retiring (verify-only), and creates a new next **in memory**. A restart returns to the sealed pair, which **brings back the key that was rotated out** as active: in-memory rotation is no answer to a key compromise (for that, seal a new pair, deploy it, and drop the old kid so it is no longer published). Rotation is also single-instance only: several instances rotate independently, each serves its own JWKS, and a token signed by one fails on the others. Production persists rotated keys sealed (e.g. in Postgres) and rotates in one place. The server enforces a minimum interval between rotations (`ROTATE_MIN_INTERVAL_SEC`, default 900 s = 15 min, the client JWKS cache time): a rotation inside it answers 429 `{"message":"rotation too soon"}` and changes nothing. The first rotation after boot is always allowed.
- **Email** is trimmed and lowercased, nothing more (no Unicode normalization): `" A@Example.com "` signs up and logs in as `a@example.com`.
- **Signup reveals whether an email is registered**: a new email gets 201, a taken one 400 `cannot sign up` (the same answer as a policy failure, but still different from 201). Login is timing-equalized; signup is a direct oracle, bounded only by its per-IP budget. Accepted for the demo; a real app answers signup with 202 and sends either a verification mail or a "you already have an account" mail.
- **logout-all does not kill other access tokens**: it revokes every refresh family plus the **presented** access token. Access tokens issued to the user's other sessions stay valid on both apps until their `exp` (at most `ACCESS_TTL_SEC`). After a password change because of a compromise, that window is the attacker's: keep the access TTL short, call `revokeAccessToken` for every access token you can see, or add a per-user "not before" (token version) that `validateUser` compares with `iat`.
- **Audience**: auth-server's own API (`/admin/*`, `/auth/logout-all`, `/me`) and resource-api accept the same audience (`AUDIENCE=example-api`), on purpose: one login serves both apps and the library issues one audience per issuer. The consequence: a token sent to resource-api (or to any future resource server on that audience) also works on auth-server's admin routes for the same user, so only give that audience to servers you trust as much as the issuer. Separate trust domains need separate audiences (another issuer config, or a token exchange).
- **CORS**: neither app enables it, which is correct for the curl / same-origin demo. If you add a SPA on `WEB_ORIGIN`, allow exactly that origin with credentials (`app.enableCors({ origin: config.webOrigin, credentials: true })`), never `origin: true` / `*` with credentials: that would let every site read `GET /me` with the cookie (GET is CSRF-exempt).
- **Ban vs login / refresh**: login and refresh re-read the user after issuing the session; if the user is banned (or gone), the new session and its access token are revoked and the answer is 401. The library knows nothing of bans, so a ban that raced a refresh, or whose `revokeAllSessions` failed, would otherwise keep refreshing. The re-read is tried twice; if both fail, the answer is a 500 and the user has to log in again, since the old refresh token is already used up.
- **Password queue**: the hasher has a finite `maxQueue`; past it, signup and login answer a constant 503 (the password was not checked) instead of queueing without limit (`src/password-busy.filter.ts`).
- **KEK in memory**: `EnvelopeModule` zeroes its copy of the KEK, but `config.kek` and `process.env.KEK` live as long as the process. The KEK is as exposed as the process is; production should fetch it from a KMS / secret manager and avoid env vars where it can.
- **Postgres**: `POSTGRES_PASSWORD` comes from env (no default), `POSTGRES_PORT` is optional, the port is bound to 127.0.0.1.
