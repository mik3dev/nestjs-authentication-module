# Envelope encryption

Covers `EnvelopeModule`, `@InjectEnvelope()`, KEKs (aes-kw and xwing), context strings, rewrap and rotation, and the threat model.

Use it to keep secrets encrypted at rest (env, config, database): signing keys, password peppers,
TOTP secrets, API credentials. Each value gets a fresh AES-256-GCM data key wrapped by a key-encryption
key (KEK). It is not for bulk data (plaintext 1-65536 bytes).

Needs `@mik3dev/auth-envelope` (optional peer) and Node >= 24.7.0 with OpenSSL >= 3.5, else
`@mik3dev/auth-envelope requires Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM)`. Import the Nest module
from `@mik3dev/nestjs-auth/envelope`; `createEnvelope` / `generateKek` from `@mik3dev/auth-envelope`.

```bash
pnpm add @mik3dev/auth-envelope
```

## 1. KEKs

| Mode | Entry | Can |
|---|---|---|
| `aes-kw` (default choice) | `{ id, mode: 'aes-kw', key }`, 32 bytes | seal and open |
| `xwing`, full | `{ id, mode: 'xwing', secretKey }`, 32-byte seed | seal and open (post-quantum hybrid ML-KEM-768 + X25519) |
| `xwing`, seal-only | `{ id, mode: 'xwing', publicKey }`, 1216 bytes | seal only |

- Keys are a `Uint8Array` / `Buffer` or canonical unpadded base64url strings. `id` matches
  `[A-Za-z0-9_-]{1,32}`. 1-64 entries, unique ids, no shared key material, exactly one
  `current: true` (it seals). An all-zero key is rejected. Any error is the constant
  `invalid envelope options`.
- An `xwing` entry takes either `secretKey` or `publicKey`, never both.
- Prefer `aes-kw`. Use `xwing` only when a writer must seal without being able to open (and read
  section 5 first).
- Store the KEK in a secret manager or KMS, **never next to the values it seals**.

Generate a KEK at runtime and hand it to your secret store (never print or log it):

```ts
import { generateKek } from '@mik3dev/auth-envelope';

/** Your secret-manager write. */
declare function storeSecret(name: string, value: string): Promise<void>;

export async function createKek(id: string): Promise<void> {
  const { key } = generateKek('aes-kw'); // base64url, 32 bytes
  await storeSecret(`kek-${id}`, key);
}
```

`generateKek('xwing')` returns `{ secretKey, publicKey }` (base64url): store them separately, the
secret for the opener, the public key only for trusted writers.

## 2. Register the module

Register once, in the root module. It is global and provides the frozen `Envelope` under the `ENVELOPE`
token; inject it with `@InjectEnvelope()` or `inject: [ENVELOPE]` in another module's factory.

```ts
import { Injectable, Module } from '@nestjs/common';
import { EnvelopeModule, InjectEnvelope, type Envelope } from '@mik3dev/nestjs-auth/envelope';

/** Your secret-manager read; returns the KEK bytes. */
declare function loadKek(id: string): Promise<Buffer>;

@Injectable()
export class TotpSecrets {
  constructor(@InjectEnvelope() private readonly envelope: Envelope) {}

  /** Context = purpose + table.column + row id: a value copied to another row does not open. */
  seal(userId: string, secret: Uint8Array): Promise<string> {
    return this.envelope.seal(secret, `data:users.totp:${userId}`);
  }

  open(userId: string, sealed: string): Promise<Buffer> {
    return this.envelope.open(sealed, `data:users.totp:${userId}`); // zero the Buffer when done
  }
}

@Module({
  imports: [
    EnvelopeModule.registerAsync({
      useFactory: async () => ({
        keks: [{ id: 'k1', mode: 'aes-kw', key: await loadKek('k1'), current: true }],
      }),
    }),
  ],
  providers: [TotpSecrets],
})
export class AppModule {}
```

- Prefer `registerAsync`: `register()` keeps the options object (the KEK bytes) alive in a closure.
- Return KEK bytes un-zeroed from the factory. After `createEnvelope` copies them, `registerAsync`
  zeroes every `Buffer` / `Uint8Array` `key` / `secretKey` in the factory result (never `publicKey`),
  also when boot fails. A `finally { key.fill(0) }` in the factory runs first and fails boot (all-zero
  KEK).
- `zeroSecrets: false` leaves the factory result untouched: use it, or return `Buffer.from(buf)`, when
  the buffer is reused elsewhere (a `ConfigService` value, a constant). A non-boolean fails boot with
  `invalid envelope options`. String KEKs are never zeroed: prefer bytes.
- Keep one copy of `@mik3dev/auth-envelope` installed (dedupe), else `instanceof EnvelopeError` fails
  across copies. Test `err.message === 'envelope open failed'` when unsure.

## 3. API and contexts

| Method | Behaviour |
|---|---|
| `seal(plaintext, context)` | `Promise<string>`, format `v1.<mode>.<kid>.<wrapped>.<iv>.<ct>`. Plaintext: string (well-formed, UTF-8) or `Uint8Array`, 1-65536 bytes |
| `open(sealed, context)` | `Promise<Buffer>`. Every failure (malformed, wrong context, tampered, unknown or seal-only kid, mode mismatch) is `EnvelopeError('envelope open failed')`, no `cause` |
| `needsRewrap(sealed)` | Pure, never throws. `true` only for a known, non-current kid of the value's mode that can open |
| `rewrap(sealed, context)` | Open + seal under the current KEK. Throws `EnvelopeError` like `open` |

- `context` is 1-256 printable ASCII characters, bound into the AAD and **not stored**: pass the same
  one to `open`. A bad context on `seal` throws `envelope context must be 1-256 printable ASCII
  characters`.
- Prefix contexts by purpose so one purpose never opens as another: `boot:signing-key:<kid>`,
  `boot:password-pepper:<id>`, `data:<table>.<column>:<row id>`.
- No version binding: an older sealed value for the same context still opens (rollback by someone who
  can write the column). If that matters, put a version in the context (`data:users.totp:42:v7`) and
  keep the version where an attacker cannot change it.
- Never pass request-controlled sealed values or contexts to `open()`: that makes the keyring a
  decryption oracle.
- Zero opened buffers when done (`buf.fill(0)`); a string made from them cannot be zeroed, so pass the
  bytes on (`importKey` and the key stores take a PEM as bytes).

## 4. Boot secrets

Sealed issuer signing key (open in the issuer's factory; `ENVELOPE` resolves without `imports` because
the module is global):

```ts
import { AuthenticationModule, StaticKeyStore } from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';

export const auth = AuthenticationModule.registerAsync({
  inject: [ENVELOPE],
  useFactory: async (envelope: Envelope) => {
    const key = await envelope.open(process.env.SIGNING_KEY_SEALED ?? '', 'boot:signing-key:main');
    try {
      return {
        // Import it here, not with `keys`: the module would read those after the zeroing below.
        keyStore: await StaticKeyStore.create([{ privateKey: key }]),
        issuer: 'https://auth.example.com',
        audience: 'example-api',
        accessTokenExpiresIn: '15m',
        refreshTokenExpiresIn: '7d',
      };
    } finally {
      key.fill(0); // the store has imported the key
    }
  },
});
```

Sealed pepper: passwords.md section 5 (there, do **not** zero in the factory; the module does).

To seal a secret once (a deploy script), generate it, seal it, store only the sealed string:

```ts
import { randomBytes } from 'node:crypto';
import { createEnvelope } from '@mik3dev/auth-envelope';

/** Your config / secret store write. */
declare function storeConfig(name: string, value: string): Promise<void>;

export async function sealNewPepper(kek: Buffer, pepperId: string): Promise<void> {
  const envelope = createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key: kek, current: true }] });
  const pepper = randomBytes(32);
  try {
    await storeConfig(`PEPPER_${pepperId}_SEALED`, await envelope.seal(pepper, `boot:password-pepper:${pepperId}`));
  } finally {
    pepper.fill(0);
  }
}
```

If the runtime never needs the boot KEK, open boot secrets with a local `createEnvelope` inside the
factory and keep that KEK out of `EnvelopeModule`, so nothing else in the process can reach it.

## 5. Threat model

- Sealing protects values at rest, not against code in your process: `ENVELOPE` is a global provider,
  any module (third-party ones included) can call `open()` if it knows the context, and the KEKs stay
  in memory for the life of the app.
- X-Wing gives confidentiality, not sender authentication: a holder of the `publicKey` can seal values
  the secret key opens as genuine (substitution). Keep the public key restricted, not published. Where
  substitution matters, use `aes-kw`.
- After rotating away from an `xwing` KEK and rewrapping, remove its entry: until then values sealed
  with the old public key still open.

## 6. KEK rotation

1. Add the new KEK with `current: true`; remove `current` from the old one but keep it in `keks`.
   Deploy.
2. Migrate stored values: where `needsRewrap(v)` is true, store `await rewrap(v, context)`. Catch per
   value and log the row id (never the value); do not stop the loop.
3. Remove the old KEK only when nothing references its kid. Removing it earlier makes those values
   fail to open.

```ts
import type { Envelope } from '@mik3dev/nestjs-auth/envelope';

export interface SealedRow {
  id: string;
  sealed: string;
}

export async function rewrapAll(
  envelope: Envelope,
  rows: AsyncIterable<SealedRow>,
  save: (id: string, sealed: string) => Promise<void>,
): Promise<string[]> {
  const failed: string[] = [];
  for await (const row of rows) {
    if (!envelope.needsRewrap(row.sealed)) continue;
    try {
      await save(row.id, await envelope.rewrap(row.sealed, `data:users.totp:${row.id}`));
    } catch {
      failed.push(row.id); // corrupt value or wrong context: investigate by id
    }
  }
  return failed;
}
```

- `needsRewrap` is `false` for a kid this ring cannot open (unknown, seal-only, other mode): find such
  values separately and rewrap them where their KEK is.
- A compromised KEK needs the values rewrapped **and** the underlying secrets rotated: rewrap does not
  change the plaintext.

Format, sizes and X-Wing draft status:
https://github.com/mik3dev/nestjs-authentication-module/tree/main/packages/auth-envelope#readme
