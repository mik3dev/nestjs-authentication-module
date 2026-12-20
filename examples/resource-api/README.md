# resource-api (resource server)

Nest 12 app that **only validates** tokens (`AuthenticationClientModule`), using the issuer's JWKS. It has no users database, never sees a key, and on Postgres reads only the issuer's `revoked_jtis` through a least-privilege role. Setup and Postgres: [../README.md](../README.md). Run `pnpm build` first.

## What it shows

| Feature | File |
|---|---|
| `AuthenticationClientModule.registerAsync`: `jwksUrl`, `issuer` / `audience` checks, optional shared revocation store, socket.io handshake extractor | `src/app.module.ts` |
| Global guard: every route closed, no `@UseGuards` | `src/notes/notes.controller.ts` |
| `@CurrentUser`, `@Roles`, `@Scopes` | `src/notes/notes.controller.ts` |
| socket.io gateway: guarded `whoami`, `@Public` `ping` | `src/events/events.gateway.ts` |
| Env config (errors name the variable only) | `src/config.ts` |
| Bootstrap: socket.io adapter (16 KiB frame cap), JSON-only 10 kb body cap | `src/create-app.ts`, `src/socket-io.adapter.ts`, `src/http-errors.ts` |

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `ISSUER` | required | must equal auth-server's (`http://localhost:3000`) |
| `AUDIENCE` | required | must equal auth-server's (`example-api`) |
| `JWKS_URL` | required | `https` only, unless `DEV_INSECURE_JWKS=1` |
| `DEV_INSECURE_JWKS` | `0` | **dev-only**: allows an `http://` JWKS URL on a loopback host only (`localhost`, `127.0.0.1`, `[::1]`; any other http host is `invalid config: JWKS_URL`). Production uses https and leaves it unset |
| `PORT` | `3001` | |
| `REVOCATION_DATABASE_URL` | unset = memory | the reader role's URL (`SELECT` on `revoked_jtis` only, set up by auth-server's migration, see [../README.md](../README.md#run-it-on-postgres)); the denylist is then the issuer's. No migration here: boot fails with `revocation store unavailable` if the table cannot be read |
| `DATABASE_URL` | must be unset | the issuer's owner URL: refused (`invalid config: DATABASE_URL`) so a shared shell cannot hand this app issuer-equivalent DB power |

This app does not read `.env.local`; pass the variables in the shell.

## Walkthrough

With both apps running and `AT` from the auth-server walkthrough:

```bash
R=http://localhost:3001
curl -s -i $R/notes -H "Authorization: Bearer $AT"            # 200 {"owner":"<sub>"}; no token -> 401
curl -s -i $R/notes/admin -H "Authorization: Bearer $AT"      # 403 for a plain user (@Roles('admin')); admin -> 200
curl -s -i $R/notes/reports -H "Authorization: Bearer $AT"    # 403 for a plain user (@Scopes('reports:read')); the seeded admin -> 200
```

resource-api fetched the JWKS from the issuer to verify these; after an issuer rotation it keeps accepting old and new tokens without refetching (the next key was already published).

### socket.io

A handshake carries the token in `auth.token` (or an `Authorization: Bearer` header). The per-message user is keyed by the message payload object: a guarded message whose payload is not an object has no per-message user and is refused as `Unauthorized`.

```js
import { io } from 'socket.io-client';
const s = io('http://localhost:3001', { auth: { token: process.env.TOKEN }, transports: ['websocket'] });
s.on('connect', async () => {
  console.log(await s.emitWithAck('ping'));              // 'pong' (@Public)
  console.log(await s.emitWithAck('whoami', { n: 1 }));  // { sub: '<uuid>' }
  s.close();
});
```

A handshake **without** a token still connects (guards do not run on `handleConnection`); `whoami` is then refused: no ack, an `exception` event `{ status: 'error', message: 'Unauthorized' }`. `ping` works either way. Do not add `@UseGuards` to the gateway: the Nest 12 global guard already covers message handlers (it would run twice).

## Security notes

- **Revocation**: in memory this app has its own denylist, so an access token logged out on auth-server is still accepted here until `exp`. With `REVOCATION_DATABASE_URL` this app reads the issuer's denylist (read-only role) and it is rejected here too. Separate resource servers or a cluster need a shared store.
- **Ban** is not seen here (no users DB): a banned user's already-issued access token works until `exp`. Keep the access TTL short.
- **JWKS cache vs rotation**: the client caches the JWKS (stale-while-revalidate after 10 min, fails closed after 1 h without a refresh). Rotate no faster than every 15 minutes.
- **`DEV_INSECURE_JWKS=1`** is for local http only, and enforced: with it, an http JWKS URL must name a loopback host, so a leaked flag cannot fetch keys in clear over a network.
- **socket.io**: the token is in the handshake, never a cookie, so a cross-site page holds no ambient credentials; CORS does not apply to the websocket transport.
- **socket.io frame cap and tokenless connections**: messages are capped at 16 KiB (`CappedIoAdapter`, `src/socket-io.adapter.ts`; socket.io's default is 1 MB), a bigger frame closes the connection. A client without a token can still connect and stay idle (only messages are guarded). To refuse those connections too, verify the handshake token in an `io.use()` / `afterInit` middleware and disconnect failures, keeping the per-message guard; cap connections per IP at the proxy.
- **Bodies**: JSON only, 10 kb cap, `__proto__` / `constructor` / `prototype` keys refused by the parser, constant `{"message":"invalid request"}` for every parser error (400 / 413 / 415). `X-Powered-By` is off.
- Behind a reverse proxy, if you add per-IP limits (this app has none), set `app.set('trust proxy', <hop count | proxy CIDR>)`, never `true` (the client controls the left-most `X-Forwarded-For` entry).
