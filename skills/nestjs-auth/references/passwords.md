# Passwords

Covers `PasswordModule`, `PasswordService`, the login flow with `verifyDummy`, `verifyAndRehash`, peppers, the length policy, HIBP and generators.

Needs `@mik3dev/auth-password` (optional peer) and Node >= 24.7.0 (`crypto.argon2`). Import the Nest
module from `@mik3dev/nestjs-auth/password`, never from the root entry.

```bash
pnpm add @mik3dev/auth-password
```

Full app (signup, login, pepper sealed with the envelope):
https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/auth-server/src/auth

## 1. Register the module

Register once, in the root module. It is global and provides `PasswordService` (inject it by class).
Never list `PasswordService` in a feature module's `providers`: Nest would build it without a hasher
and it throws `invalid password service`.

```ts
import { Module } from '@nestjs/common';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';

@Module({
  imports: [
    PasswordModule.register({
      hasher: { passes: 3 }, // argon2id; defaults m=19456 KiB, t=2, p=1
      policy: { minLength: 15 }, // the default (NIST: password as the only factor); 8 behind a second factor
      breachCheck: {}, // HIBP k-anonymity check, fail-open; omit or false = no network call
    }),
  ],
})
export class AppModule {}
```

`PasswordModule.register()` with no argument uses every default. Options:

| Key | Goes to | Notes |
|---|---|---|
| `hasher` | `createPasswordHasher` | `memoryKiB` (19456-1048576, default 19456), `passes` (2-64, default 2), `parallelism` (1-16, default 1), `peppers`, `allowUnpepperedHashes`, `maxConcurrency` (1-256), `maxQueue` (from 0, default no limit), `maxStoredMemoryKiB`, `maxStoredPasses` |
| `policy` | `checkPassword` | `minLength` (default 15), `maxLength` (64-1024, default 64), `forbiddenWords` |
| `breachCheck` | `hibpBreachChecker` | Default off. `{}` = on with defaults; `{ failClosed: true, timeoutMs, minCount, onError }` |

- Unknown keys fail boot, at every level (a typo such as `memoryKib` is an error, not a default).
  Errors are constant: `invalid password module options`, `invalid password hasher options`,
  `invalid password policy options`, `invalid breach checker options`.
- The policy is validated at boot with one local check (no network), so a bad policy fails boot.

## 2. `PasswordService`

| Method | Returns |
|---|---|
| `hash(password)` | PHC string `$argon2id$v=19$m=...,t=...,p=...$salt$tag` (with `pv=<id>` when peppered). Throws `invalid password` for an empty, lone-surrogate or > 1024-byte (after NFKC) password |
| `verify(hash, password)` | `true` / `false`; never throws on a bad hash (malformed, over-limit or unknown pepper cost one dummy argon2 run) |
| `needsRehash(hash)` | `true` for weaker parameters, a short salt / tag, or a non-current pepper |
| `verifyDummy(password)` | Always `false`, same cost as a real verify |
| `verifyAndRehash(hash, password)` | `{ ok: false }`, `{ ok: true }`, or `{ ok: true, newHash }` when `needsRehash` was true (left out if the queue is full by then). Never calls `verifyDummy` |
| `check(password)` | `{ ok, problems }`; problems are `too_short`, `too_long`, `contains_forbidden_word`, `breached` |
| `policy` | `{ minLength, maxLength }` in force, defaults included (a property). Use it in messages, never repeat the numbers |
| `generatePassword(options?)` / `generatePassphrase(options?)` | Random password (default 20 chars A-Z a-z 0-9) / EFF passphrase (default 6 words, `-`). With 7 words or more it can exceed the default `maxLength` of 64 |

## 3. Login

1. Throttle the route first (per IP and per account). Argon2 runs through one app-wide FIFO queue
   without a limit by default: an unthrottled login starves signup and every other verify. Also set
   `hasher.maxQueue` and answer 503 when it is full (section 7).
2. Validate the body with bounds (string, max length) and cap the body size.
3. Look up the user. **Unknown user: `await verifyDummy(password)` then 401**, so timing does not
   reveal which accounts exist.
4. `verifyAndRehash`; on `ok: false` answer the same 401. When `newHash` is present, store it **only over
   the hash that was verified** (`UPDATE ... WHERE id = $1 AND password_hash = $2`) and answer the same
   401 if nothing was written. An unconditional update can undo a password change that lands during
   the login, and the old password works again.
5. `issueSession` (issuer.md).

```ts
import { Body, Controller, HttpCode, Post, UnauthorizedException } from '@nestjs/common';
import { AuthenticationService, Public, type Session } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';

export interface UserRecord {
  id: string;
  passwordHash: string;
}

/** Your repository; provide it under this class token. */
export abstract class UsersRepository {
  abstract findByEmail(email: string): Promise<UserRecord | undefined>;
  /** Writes only if the stored hash is still `verifiedHash`; false when it wrote nothing. */
  abstract updatePasswordHash(id: string, verifiedHash: string, newHash: string): Promise<boolean>;
}

@Controller('auth')
export class LoginController {
  constructor(
    private readonly passwords: PasswordService,
    private readonly auth: AuthenticationService,
    private readonly users: UsersRepository,
  ) {}

  @Public() // add a throttler guard here (for example @nestjs/throttler)
  @HttpCode(200)
  @Post('login')
  async login(@Body('email') email: unknown, @Body('password') password: unknown): Promise<Session> {
    if (typeof email !== 'string' || typeof password !== 'string' || email.length > 254 || password.length > 1024) {
      throw new UnauthorizedException();
    }
    const user = await this.users.findByEmail(email.trim().toLowerCase());
    if (!user) {
      await this.passwords.verifyDummy(password); // same cost as a real verify
      throw new UnauthorizedException();
    }
    const result = await this.passwords.verifyAndRehash(user.passwordHash, password);
    if (!result.ok) throw new UnauthorizedException();
    if (
      result.newHash &&
      // UPDATE users SET password_hash = $3 WHERE id = $1 AND password_hash = $2; true if it wrote
      !(await this.users.updatePasswordHash(user.id, user.passwordHash, result.newHash))
    ) {
      throw new UnauthorizedException(); // the password was changed during this login
    }
    return this.auth.issueSession(user.id, { amr: ['pwd'] });
  }
}
```

The 401 is the same for every failure. Do not tell the client whether the account exists.

## 4. Signup and password change

1. `check(password)` first. Reject on `ok: false` (return the `problems` codes; they reveal nothing
   about other users). Its default `maxLength` (64 code points) also keeps `hash` from throwing.
2. `hash(password)` and store the PHC string.
3. On a password change, call `revokeAllSessions(userId)` (issuer.md).

`check()` uses the boot-time policy only. For per-user forbidden words (username, email local part),
call `checkPassword` from `@mik3dev/auth-password` with the same options plus `forbiddenWords`:

```ts
import { checkPassword, type PasswordCheckResult } from '@mik3dev/auth-password';

export function checkForUser(password: string, username: string, email: string): Promise<PasswordCheckResult> {
  const local = email.split('@')[0] ?? '';
  // Words under 4 code points are ignored. Add the breachChecker here too if you use HIBP.
  return checkPassword(password, { minLength: 15, forbiddenWords: [username, local] });
}
```

Policy is length only (NIST SP 800-63B): never add composition rules (digit, symbol, case). Keep the
15-character minimum when the password is the only factor; `minLength: 8` is for logins that also ask
for a second factor.

## 5. Peppers

A pepper is a secret of at least 32 bytes kept outside the database; the password is HMAC-SHA-256'd
with it before argon2 and the hash records its id (`pv=<id>`).

- `peppers: [{ id, secret, current? }]`: 0-64 entries (an empty list = no pepper), unique `id`s
  matching `[A-Za-z0-9_-]{1,32}`, `secret` a real `Uint8Array` / `Buffer` of >= 32 bytes, not all
  zero. A single entry is current unless it sets `current: false`; with several, exactly one has
  `current: true`.
- Generate it with `crypto.randomBytes(32)` and keep it in a secret manager, or sealed (envelope.md).
- Rotate: add the new pepper as `current`, keep the old ids. Users move to it on next login
  (`needsRehash` is true for an old id).
- Retire an id only when no stored hash uses it: a hash whose pepper id is not configured never
  verifies, so removing it locks those users out.
- First pepper over existing unpeppered hashes: set `allowUnpepperedHashes: true` during the migration
  only, then remove it.

Load a sealed pepper with `registerAsync`, and return the opened buffer **without zeroing it**: the
module zeroes every `Buffer` / `Uint8Array` pepper in the factory result after the hasher copied it,
also on boot failure. A `finally { secret.fill(0) }` in the factory would run first and fail boot
(all-zero pepper).

```ts
import { Module } from '@nestjs/common';
import { ENVELOPE, EnvelopeModule, type Envelope } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';

@Module({
  imports: [
    EnvelopeModule.registerAsync({
      useFactory: () => ({
        keks: [{ id: 'k1', mode: 'aes-kw', key: Buffer.from(process.env.KEK_K1 ?? '', 'base64url'), current: true }],
      }),
    }),
    PasswordModule.registerAsync({
      inject: [ENVELOPE],
      useFactory: async (envelope: Envelope) => ({
        hasher: {
          peppers: [
            {
              id: 'p1',
              secret: await envelope.open(process.env.PEPPER_P1_SEALED ?? '', 'boot:password-pepper:p1'),
              current: true,
            },
          ],
        },
      }),
    }),
  ],
})
export class AppModule {}
```

- `registerAsync({ zeroSecrets: false })` leaves the factory result untouched. Use it (or return a
  fresh `Buffer.from(buf)`) when the buffer is also used elsewhere (a `ConfigService` value, a cached
  constant). A non-boolean `zeroSecrets` fails boot with `invalid password module options`.
- A string pepper is never zeroed: prefer bytes. Prefer `registerAsync` over `register()` for
  peppers, so the secret is not held in a module-level constant.
- If the factory throws after `open()`, zero what it opened yourself (catch, `fill(0)`, rethrow).

## 6. Breach check (HIBP)

- `breachCheck: {}` sends only the first 5 hex characters of the password's SHA-1 to the Have I Been
  Pwned range API (k-anonymity, padded, no redirects, 1 MiB cap, 2 s timeout). An empty response is a
  failure. `timeoutMs` is at most 2147483647.
- Fail-open by default: an outage lets the password through. Pass `onError` to log it (it receives a
  generic `breach check failed: <reason>`, never the password). `failClosed: true` rejects instead,
  with `breach check failed`.
- It runs only when the other policy checks pass, and only in `check()` (never in `hash` / `verify`).

## 7. Sizing

- `maxConcurrency` defaults to `min(availableParallelism, UV_THREADPOOL_SIZE - 1)`, at least 1, so one
  libuv thread stays free for fs / dns. Peak memory is about `maxConcurrency` x `memoryKiB`.
- Raise `UV_THREADPOOL_SIZE` (before any async I/O) for more login throughput; the default follows.
- `maxQueue` caps the calls that wait (default: no limit). One more rejects with `PasswordQueueFullError`
  from `hash`, `verify` and `verifyDummy` alike, and from `verifyAndRehash` when its verify is refused (a
  refused rehash only drops `newHash`). The longest wait is about `maxQueue` x time of one hash /
  `maxConcurrency` (100 x 26 ms / 3 = 0.9 s). It does not replace the throttler.
- Uncaught, that error is a 500. Map it to a 503 with a global interceptor (HTTP routes and GraphQL
  resolvers; in a guard, catch it yourself). Never turn it into a 401 or count it as a
  failed login: the password was not checked.

```ts
import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  Module,
  type NestInterceptor,
  ServiceUnavailableException,
} from '@nestjs/common';
import { APP_INTERCEPTOR } from '@nestjs/core';
import { PasswordQueueFullError } from '@mik3dev/nestjs-auth/password';
import { catchError, type Observable } from 'rxjs';

@Injectable()
export class PasswordQueueFullInterceptor implements NestInterceptor {
  intercept(_context: ExecutionContext, next: CallHandler): Observable<unknown> {
    return next.handle().pipe(
      catchError((error: unknown) => {
        throw error instanceof PasswordQueueFullError ? new ServiceUnavailableException() : error;
      }),
    );
  }
}

@Module({ providers: [{ provide: APP_INTERCEPTOR, useClass: PasswordQueueFullInterceptor }] })
export class PasswordQueueModule {}
```

- A stored hash is accepted up to m = 262144 KiB and t = 16 (`maxStoredMemoryKiB`,
  `maxStoredPasses`), so a tampered row cannot force a huge allocation.
- Hashes from other argon2id libraries verify if they pass the strict PHC parse; non-ASCII passwords
  hashed elsewhere without NFKC normalization may never verify (those users reset). They carry no
  `pv`, so with `peppers` configured they need `allowUnpepperedHashes: true` during the migration
  (otherwise they verify `false`); `needsRehash` is true for them, so rehash on login, then remove it.
