# Examples

Two runnable Nest 12 apps built on `@mik3dev/nestjs-auth`, plus an end-to-end suite that runs both together. They are demos of the library, not a product: read the code, run it, break it.

| App | What it is | README |
|---|---|---|
| [`auth-server`](auth-server) | Issuer: signup / login / refresh / logout, cookie login, admin, key rotation, JWKS | [auth-server/README.md](auth-server/README.md) |
| [`resource-api`](resource-api) | Resource server: validates the issuer's tokens through its JWKS; HTTP routes and a socket.io gateway | [resource-api/README.md](resource-api/README.md) |
| [`e2e`](e2e) (`examples-e2e`) | Both apps booted in-process, every flow over HTTP / socket.io, in memory and against Postgres | (this file) |

Needs Node >= 24.7.0 (`.nvmrc` is 24) and pnpm.

## Setup (do this first)

The apps consume the libraries from their **built `dist`**, and `auth-server` / `resource-api` take `@mik3dev/nestjs-auth` as a pnpm `injected` dependency (a copy, so the whole app shares one `@nestjs/core`). So, from the repo root:

```bash
pnpm install --frozen-lockfile
pnpm build        # builds the libraries and the example apps
```

**Re-run `pnpm build` after changing any library** (or an example) before starting or testing; a stale `dist` is the usual cause of "my change does nothing".

## Run it (in memory)

```bash
pnpm --filter auth-server dev:secrets   # once: writes examples/auth-server/.env.local (mode 0600), prints only the path
pnpm --filter auth-server start         # http://localhost:3000
```

In a second shell:

```bash
ISSUER=http://localhost:3000 AUDIENCE=example-api \
JWKS_URL=http://localhost:3000/.well-known/jwks.json DEV_INSECURE_JWKS=1 \
  pnpm --filter resource-api start      # http://localhost:3001
```

`.env.local` is read by `auth-server` only (`resource-api` reads the shell env). Then follow the walkthrough in [auth-server/README.md](auth-server/README.md#walkthrough) and [resource-api/README.md](resource-api/README.md#walkthrough).

> **`.env.local` is dev-only.** It holds the KEK **next to** the values it seals (signing keys, password pepper), so it protects nothing if the file leaks. It is git-ignored (`examples/**/.env.local*`, and the writer's temp files `*.dev-secrets.tmp`); a custom path passed to `dev:secrets` must be git-ignored by you. If `dev:secrets` is killed mid-write (Ctrl-C, crash), a `.<name>.<hex>.dev-secrets.tmp` file (mode 0600, git-ignored) holding every secret can stay next to the target: delete it. In production the KEK comes from a secret manager / KMS and the sealed values from config.

## Run it on Postgres

Without `DATABASE_URL` everything (users, refresh tokens, revoked access tokens) lives in memory and is lost on restart. With it, auth-server owns the schema, and resource-api reads only the denylist through its own **least-privilege role**:

Generate the two passwords once and keep them (for example in a git-ignored, mode 0600 env file you `source`); never paste them into docs or commit them:

```bash
# once
export POSTGRES_PASSWORD=$(openssl rand -hex 16)          # required: the compose file has no default
export RESOURCE_API_DB_PASSWORD=$(openssl rand -hex 16)   # the reader role's password
# export POSTGRES_PORT=55432                              # optional, default 5432 (host side; bound to 127.0.0.1)
docker compose -f examples/docker-compose.yml up -d --wait
```

Shell 1, auth-server (owner). Its migration creates role `resource_api` and grants it `SELECT` on `revoked_jtis` only. Needs `POSTGRES_PASSWORD`, `RESOURCE_API_DB_PASSWORD` (and `POSTGRES_PORT` if you moved it) exported in this shell:

```bash
DATABASE_URL=postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:${POSTGRES_PORT:-5432}/postgres \
RESOURCE_API_DB_ROLE=resource_api RESOURCE_API_DB_PASSWORD=$RESOURCE_API_DB_PASSWORD \
  pnpm --filter auth-server start
```

Shell 2, resource-api (reader), after auth-server has migrated. A new shell has none of the variables above: export `RESOURCE_API_DB_PASSWORD` (the same value as shell 1) and `POSTGRES_PORT` (if moved) again first, or `source` the same env file. It never needs `POSTGRES_PASSWORD`:

```bash
REVOCATION_DATABASE_URL=postgres://resource_api:$RESOURCE_API_DB_PASSWORD@127.0.0.1:${POSTGRES_PORT:-5432}/postgres \
ISSUER=http://localhost:3000 AUDIENCE=example-api \
JWKS_URL=http://localhost:3000/.well-known/jwks.json DEV_INSECURE_JWKS=1 \
  pnpm --filter resource-api start
```

With an empty `RESOURCE_API_DB_PASSWORD` the URL has no password and resource-api fails closed (`revocation store unavailable`).

**Never give resource-api the issuer's `DATABASE_URL`** (it refuses that variable). With write access to `refresh_tokens` or `users`, a compromised resource server could plant a refresh token for the admin and have the issuer mint a genuine admin token: every resource server would be as powerful as the issuer. The reader role has `USAGE` on the schema and `SELECT` on `revoked_jtis`, nothing else (no insert, update, delete or DDL). The migration refuses a role with any further power, created by it or out of band: superuser, `CREATEROLE`, `CREATEDB`, `BYPASSRLS`, `REPLICATION`, membership in any role, or the issuer's own role (constant `invalid resource-api role`). resource-api does not migrate: it checks it can read `revoked_jtis` at boot and otherwise fails closed (`revocation store unavailable`).

The password never reaches Postgres in clear: the migration computes a SCRAM-SHA-256 verifier itself and sends `CREATE ROLE ... PASSWORD 'SCRAM-SHA-256$4096:...'`, so a server log or `pg_stat_statements` sees only the salted verifier. Creating the role is cluster-wide while the migration lock is per database: if another issuer creates it at the same moment, the loser carries on to the checks. **Out of band (recommended in production)**: create the role yourself (`CREATE ROLE resource_api LOGIN` + psql `\password resource_api`, which also sends a verifier) and set only `RESOURCE_API_DB_ROLE`; the issuer then only checks and grants it, and its own role needs no `CREATEROLE`. An existing role keeps its password. The superuser `postgres` in the issuer URL above is dev-only too: in production the issuer connects as a non-superuser owner of its tables.

The schema ([`auth-server/src/storage/pg/schema.sql`](auth-server/src/storage/pg/schema.sql)) is applied at boot by auth-server and is idempotent (`CREATE TABLE IF NOT EXISTS`). Time columns are `double precision` epoch milliseconds. Nothing prunes old rows: the pruning statements are in `schema.sql` (run them from cron / `pg_cron`; read its caveat on revoked-family rows first). Stop with `docker compose -f examples/docker-compose.yml down -v`.

## Tests

```bash
pnpm test:examples                                      # build, type-check, unit tests, e2e in memory (always: it unsets DATABASE_URL & co.)
DATABASE_URL=... pnpm test:examples:pg                  # the same against Postgres (fails without DATABASE_URL)
```

`DATABASE_URL` is the issuer's (owner, here the superuser) URL; the pg specs create a random least-privilege reader role per run for resource-api and drop it afterwards. Not part of `pnpm test` / the pre-commit hook (needs a build, slow). CI runs both on Node 24 (tsdown, used by `pnpm build`, needs >= 24.11; the 24.7.0 runtime floor is covered by the `runtime-floor` job for the libraries); the Postgres job uses a digest-pinned service container with a throwaway password.

What the e2e covers (both apps real): sign → verify through the JWKS; one key rotation with old and new tokens accepted without a refetch; refresh rotation and reuse detection (family revoked); a refresh token used as an access token → 401; `alg: none` and HS256-with-the-public-key tokens → 401; signup policy; wrong password / unknown user (same 401); throttled login (429); rehash on login; `@Roles` / `@Scopes` / `@RequireAmr` 403; banned user 401; logout / logout-all revoke; cookie flow with CSRF accept / reject; socket.io (see below); expired access token → 401.

socket.io, precisely: a handshake **without** a token still connects (the library's global guard covers message handlers, not `handleConnection`). Guarded messages (`whoami`) are then refused with `Unauthorized`; `@Public` ones (`ping`) work. A handshake with a token makes `whoami` return the per-message user.

## Production notes

- **KEK**: from a secret manager / KMS, never next to the sealed values. Sealed values from config.
- **Rotated keys live in memory only** (`SealedKeyStore`): a restart returns to the sealed active / next pair, re-activating a key that was rotated out, so this rotation cannot answer a key compromise (re-seal new keys and remove the old kid). With several instances each rotates on its own and their JWKS diverge: rotate in one instance only, or persist. A real deployment persists rotated keys sealed (e.g. in Postgres). The example does not.
- **Rotation interval >= 15 minutes**, longer than the client's JWKS cache, or the `next` pre-publication is defeated: auth-server enforces it (`ROTATE_MIN_INTERVAL_SEC`, default 900; a rotation inside it is a 429). The e2e sets 1 s. The e2e does exactly one rotation.
- **`DEV_INSECURE_JWKS=1` is dev-only** (allows an `http://` JWKS URL, loopback hosts only). Production serves the JWKS over https and leaves it unset.
- **Revocation needs a shared store.** In memory each app has its own denylist. On Postgres both use `PgTokenRevocationStore` over one `revoked_jtis` table: auth-server writes it, resource-api reads it as the reader role. A cluster or separate resource servers need a shared store too.
- **Behind a reverse proxy** set `app.set('trust proxy', 1)` (the number of proxy hops in front of the app) or the proxy's address / CIDR (`app.set('trust proxy', '10.0.0.0/8')`), on the `NestExpressApplication` in `create-app.ts`. **Never `true`**: Express then takes the left-most `X-Forwarded-For` entry, which the client writes, so every request gets a fresh per-IP budget. Without it every client shares the proxy's IP and one bucket. The examples do not set it. Login also has a per-account budget (`LOGIN_ACCOUNT_LIMIT`), which does not depend on the IP. Several instances need a shared throttler storage (e.g. Redis), or each counts alone.
- **Email normalization** is trim + lowercase only (no Unicode normalization).
- **Known trade-offs, documented in [auth-server/README.md](auth-server/README.md#security-notes)**: signup reveals whether an email exists; `logout-all` leaves the user's other access tokens valid until `exp`; both apps share one audience; no CORS (add one for `WEB_ORIGIN` only, with credentials).
