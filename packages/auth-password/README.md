# @mik3dev/auth-password

> **Status: alpha.** The API will change before 1.0.

Framework-agnostic password hashing with the native `crypto.argon2` (argon2id), a NIST-style password policy, a HIBP breach checker and unbiased generators. Zero runtime dependencies. It does not depend on NestJS or on `@mik3dev/nestjs-auth`.

- argon2id (RFC 9106) with a self-describing PHC string, per-hash parameters and `needsRehash`
- Optional peppers (HMAC-SHA-256 pre-hash) with rotation: the pepper id is stored in the hash (`pv=<id>`)
- Constant-cost misses: unknown user, malformed hash and unknown pepper all cost one argon2 run (`verifyDummy`)
- Async argon2 only, behind a FIFO concurrency cap, so it never blocks the event loop
- Password policy by length, no composition rules (NIST SP 800-63B), optional k-anonymity breach check
- Rejection-sampled password and EFF-wordlist passphrase generators (`crypto.randomInt`)

## Installation

```bash
pnpm add @mik3dev/auth-password
```

Requires **Node >= 24.7.0**. `crypto.argon2` landed in Node 24.7.0 and is still marked stability 1 (experimental) upstream, so its surface may change in a Node minor. `createPasswordHasher` throws `@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)` on an older Node. Dual ESM/CJS.

## Hashing

```ts
import { createPasswordHasher } from '@mik3dev/auth-password';

const hasher = createPasswordHasher();

const hash = await hasher.hash(password); // $argon2id$v=19$m=19456,t=2,p=1$<salt>$<tag>
await hasher.verify(hash, password); // true | false
hasher.needsRehash(hash); // true when the parameters are weaker than yours, or the pepper is not the current one
await hasher.verifyDummy(password); // always false, same cost as a real verify
```

Defaults are the OWASP minimum (m = 19456 KiB, t = 2, p = 1; about 26 ms on a laptop). Options:

| Option | Default | Bounds |
|---|---|---|
| `memoryKiB` | 19456 | 19456 to 1048576 |
| `passes` | 2 | 2 to 64 |
| `parallelism` | 1 | 1 to 16 |
| `peppers` | none | see [Peppers](#peppers) |
| `allowUnpepperedHashes` | `false` | boolean, migration only |
| `maxConcurrency` | `min(os.availableParallelism(), UV_THREADPOOL_SIZE - 1)`, at least 1 | integer 1 to 256 |
| `maxQueue` | no limit | integer from 0; see [Limiting the queue](#limiting-the-queue) |
| `maxStoredMemoryKiB` | 262144 (256 MiB) | 19456 to 1048576 |
| `maxStoredPasses` | 16 | 2 to 64 |

Behaviour worth knowing:

- Passwords are NFKC-normalized, must be non-empty and at most 1024 UTF-8 bytes after normalization. Strings with lone surrogates are rejected too. `hash` throws `invalid password` otherwise; `verify` returns `false`.
- Salt is 16 random bytes, tag 32 bytes, argon2id v=0x13.
- `verify` never throws on a bad hash: malformed, non-argon2id, out-of-bounds or unknown-pepper hashes return `false` after a dummy argon2 run, so timing does not reveal why. Equal cost holds when the stored hash uses the current params: a legacy hash with weaker params verifies faster until it is rehashed on login (use `needsRehash`). A stored hash may use up to m = 262144 KiB and t = 16 (or your configured values if higher), so a tampered row cannot make a verify allocate gigabytes. The ceilings are `max(memoryKiB, maxStoredMemoryKiB)` and `max(passes, maxStoredPasses)`: lowering `memoryKiB` / `passes` below values already stored above 256 MiB / t=16 needs `maxStoredMemoryKiB` / `maxStoredPasses`, or those users get `false`. Peak memory is about `maxConcurrency` x max(`memoryKiB`, stored m up to the stored ceiling): a planted or legacy row can make one verify use up to 256 MiB (or your ceiling).
- **Rate limit login attempts before `verify`.** The argon2 queue is FIFO and has no limit by default, so a flood grows latency without bound: also set [`maxQueue`](#limiting-the-queue).
- `needsRehash` is also `true` when a stored salt is under 16 bytes or a tag under 32 bytes.
- **Unknown option keys are rejected by every factory** (hasher, pepper entries, policy, HIBP, generators), even keys set to `undefined`. A typo such as `memoryKib` fails at boot instead of silently using the default.
- **Options are read as own properties only**, in every factory and in pepper entries: a value on the prototype or a class getter counts as absent (so a hasher `peppers` set that way means no pepper). A throwing getter or Proxy trap fails with the factory's constant options error.
- **Errors carry constant messages** (`invalid password hasher options`, `invalid password`, `breach check failed`) and never include the password, a pepper, a hash or an option value.

### Login flow

Look up the user first, and always spend one argon2 run, so a missing account is not distinguishable by timing:

```ts
async function login(email: string, password: string) {
  const user = await users.findByEmail(email);
  const ok = user ? await hasher.verify(user.passwordHash, password) : await hasher.verifyDummy(password);
  if (!user || !ok) throw new UnauthorizedException(); // one generic response for both

  if (hasher.needsRehash(user.passwordHash)) {
    // Only over the hash that was verified: UPDATE ... WHERE id = $1 AND password_hash = $2.
    // Otherwise a password change that lands meanwhile is undone, and the old password works again.
    const saved = await users.updatePasswordHash(user.id, user.passwordHash, await hasher.hash(password));
    if (!saved) throw new UnauthorizedException();
  }
  return auth.issueSession(user.id, { amr: ['pwd'] }); // AuthenticationService from @mik3dev/nestjs-auth
}
```

### Nest provider

In a Nest app, use `PasswordModule` / `PasswordService` from `@mik3dev/nestjs-auth/password` (see [the nestjs-auth README](../nestjs-auth/README.md#passwordmodule)): it wires the hasher, policy and optional HIBP check, and zeroes a factory's pepper after boot. Without the module, provide the hasher yourself:

```ts
export const PASSWORD_HASHER = Symbol('PASSWORD_HASHER');

@Module({
  providers: [
    {
      provide: PASSWORD_HASHER,
      useValue: createPasswordHasher({ peppers: [{ id: 'p1', secret: Buffer.from(process.env.PEPPER_P1!, 'base64') }] }),
    },
  ],
  exports: [PASSWORD_HASHER],
})
export class PasswordsModule {}
```

### Peppers

A pepper is a secret of at least 32 bytes kept outside the database. The password is HMAC-SHA-256'd with it before argon2, and the hash records which one (`pv=<id>`). Up to 64 peppers; ids match `[A-Za-z0-9_-]{1,32}`; exactly one pepper is `current` (a single entry is current by default). A secret whose bytes are all zero is rejected (`invalid password hasher options`): it usually means the buffer was zeroed before the hasher copied it.

```ts
createPasswordHasher({
  peppers: [
    { id: 'p2', secret: newSecret, current: true }, // new hashes
    { id: 'p1', secret: oldSecret }, // still verifies existing hashes
  ],
});
```

Runbook:

1. Generate 32 random bytes (`crypto.randomBytes(32)`) and store them in a secret manager, never in the repo or the database.
2. **Rotate:** add the new pepper as `current`, keep the old ids configured. `needsRehash` is `true` for hashes under an old id, so users move over on their next login (the login flow above).
3. **Retire:** remove an id only after no stored hash uses it. A hash whose pepper id is not configured never verifies, so removing an id locks out every user not yet rehashed.
4. **Adding a first pepper over existing users:** their hashes have no `pv`, and a hasher with peppers refuses them by default. Set `allowUnpepperedHashes: true` during the migration (they verify, and `needsRehash` returns `true`), then remove the flag once they have rehashed.

### Sizing `maxConcurrency`

Each argon2 run is one libuv threadpool job holding `memoryKiB` of memory. All hasher calls share one FIFO semaphore of `maxConcurrency` slots; extra calls wait their turn (up to `maxQueue` of them) instead of flooding the pool.

- Peak memory is about `maxConcurrency x memoryKiB` (default: at most 3 x 19 MiB with the default pool of 4).
- The libuv pool (`UV_THREADPOOL_SIZE`, default 4) is also used by `fs`, `dns` and `zlib`. The default keeps one pool thread free for them (`UV_THREADPOOL_SIZE` is read at hasher creation; invalid values count as 4). For more login throughput raise `UV_THREADPOOL_SIZE` (before any async I/O starts) and the default follows; an explicit `maxConcurrency` above `UV_THREADPOOL_SIZE - 1` can starve fs / dns.

### Limiting the queue

A rate limit per IP or per account does not cap the total, and a queued call runs even if its client has left. `maxQueue` is the most calls that may wait for a slot; one more rejects at once with `PasswordQueueFullError` (`password hash queue is full`):

```ts
import { createPasswordHasher, PasswordQueueFullError } from '@mik3dev/auth-password';

const hasher = createPasswordHasher({ maxQueue: 100 });

async function passwordStatus(hash: string, password: string): Promise<200 | 401 | 503> {
  try {
    return (await hasher.verify(hash, password)) ? 200 : 401;
  } catch (error) {
    // The password was not checked: 503, not 401, and do not count a failed login.
    if (error instanceof PasswordQueueFullError) return 503;
    throw error;
  }
}
```

- `hash`, `verify` and `verifyDummy` share the queue and reject alike, whatever the stored hash is, so a full queue does not tell known users from unknown ones. Keep it so: give both the same 503.
- The last call in a full queue waits about `maxQueue x time of one hash / maxConcurrency`: 100 waiting calls of 26 ms with 3 slots are about 0.9 s. Choose the longest wait that you accept and work back from it.
- It bounds the wait, it does not stop a flood: whoever fills the queue gets everybody else a 503. Keep the rate limit in front.
- When a login has verified the password and only the rehash is refused, let the user in and upgrade the hash at the next login. `verifyAndRehash` of [`PasswordService`](../nestjs-auth/README.md#passwordmodule) does that.

### Hashes from other libraries

Standard `$argon2id$v=19$m=..,t=..,p=..$salt$tag` strings from other libraries verify when they pass the strict PHC parse and their parameters are within the stored-hash ceiling (anything else returns `false`), and `needsRehash` flags them when weaker than yours. Passwords are NFKC-normalized before hashing here. A hash made elsewhere from a **non-ASCII password without NFKC normalization** may never verify; affected users must reset their password. ASCII passwords are unaffected.

## Policy

```ts
import { checkPassword, hibpBreachChecker } from '@mik3dev/auth-password';

const result = await checkPassword(password, {
  minLength: 15, // the default; 8 is enough behind a second factor
  forbiddenWords: [username, emailLocalPart], // words under 4 code points are ignored
  breachChecker: hibpBreachChecker(),
});
// { ok: false, problems: ['too_short' | 'too_long' | 'contains_forbidden_word' | 'breached'] }
```

Following NIST SP 800-63B: length is counted in code points after NFKC, there are **no composition rules** (no "one digit, one symbol"), and spaces and all Unicode are allowed. [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) requires at least 15 characters when the password is the only factor, which is the default, and at least 8 when it is one of several: set `minLength: 8` for those logins. `maxLength` defaults to 64 and must be between 64 and 1024. `DEFAULT_PASSWORD_POLICY` (`{ minLength: 15, maxLength: 64 }`) has both defaults, for messages and hints. Policy options are validated on each `checkPassword` call, not at boot. The breach check runs only when the other checks pass. A `breachChecker` of your own gets the password after NFKC, the form that is hashed (so normalize a list of your own with NFKC as well), and has to answer `true` or `false`: with anything else `checkPassword` rejects with `Error('breach check failed')`.

### HIBP breach check

`hibpBreachChecker` uses the Have I Been Pwned range API with k-anonymity: only the first 5 hex characters of the SHA-1 of the password leave your server, over HTTPS, with `Add-Padding`. The response is size-capped (1 MiB) and validated line by line, an empty one is a failure, and redirects are refused.

| Option | Default |
|---|---|
| `timeoutMs` | 2000 (whole request, body included; at most 2147483647) |
| `failClosed` | `false`: any failure counts as "not breached" |
| `minCount` | 1: breach count that counts as breached |
| `onError` | none |
| `fetch` | global `fetch` (for tests) |

It is **fail-open by default**: if HIBP is down or slow, sign-ups still work. Wire `onError` to your logger. It receives a generic `Error` (`breach check failed: <reason>`) and never the password, its hash or the hash prefix. With `failClosed: true`, failures reject with `Error('breach check failed')`.

```ts
import { Logger } from '@nestjs/common';

const logger = new Logger('PasswordPolicy');
const breachChecker = hibpBreachChecker({ onError: (error) => logger.warn(String(error)) });
```

## Generators

```ts
import { generatePassphrase, generatePassword } from '@mik3dev/auth-password';

generatePassword(); // 20 chars from A-Z a-z 0-9 (about 119 bits)
generatePassword({ length: 32, alphabet: 'abcdef0123456789' });
generatePassphrase(); // 6 EFF words joined by '-' (about 77 bits)
generatePassphrase({ words: 6, separator: ' ' });
```

`generatePassword`: `length` 8 to 1024 (default 20; under 15 the result does not pass the default policy), `alphabet` of 2 to 1024 unique code points that NFKC does not change, alone or next to each other (`e` plus a combining accent is refused: it would shorten the password). `generatePassphrase`: `words` 4 to 64 (default 6; with a one-character separator 6 words always pass the default policy, but 7 or more can exceed its `maxLength` of 64, and 8 do about one time in three: raise `maxLength` to use them), `separator` well-formed and up to 8 code points. `hash()` takes at most 1024 UTF-8 bytes, so keep long outputs with non-ASCII symbols or separators under that. Every pick is a uniform `crypto.randomInt`, so there is no modulo bias. With the default `-` separator a passphrase does not split back into words unambiguously (some EFF words, such as `drop-down`, contain `-`); entropy is unaffected. Use another separator if you need to split.

## Versioning

See [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning): exported names, options, defaults and types are stable from `1.0.0` on; error texts are not. `checkPassword` returns codes in `problems`, and `hash` never refuses a password that passed it.

## Attribution

The passphrase wordlist is the [EFF large wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) (7776 words), (c) Electronic Frontier Foundation, licensed [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/). Changes: dice indices removed. See `NOTICE`.

## License

MIT
