# @mik3dev/auth-envelope

> **Status: alpha.** The API will change before 1.0.

Framework-agnostic envelope encryption. Each value is encrypted with AES-256-GCM under a fresh random data key (DEK); the DEK is wrapped by a key-encryption key (KEK): AES-KW (RFC 3394) or the hybrid post-quantum X-Wing KEM (ML-KEM-768 + X25519). Zero runtime dependencies. It does not depend on NestJS or on the other `@mik3dev` packages.

Typical use: keep secrets (a JWT signing key, a password pepper, API credentials) encrypted at rest or in config, and `open` them once at boot.

## Installation

```bash
pnpm add @mik3dev/auth-envelope
```

Requires **Node >= 24.7.0** with OpenSSL >= 3.5 (ML-KEM in `node:crypto`). `createEnvelope` and `generateKek('xwing')` throw `@mik3dev/auth-envelope requires Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM)` when ML-KEM-768 or `crypto.encapsulate` is missing. Dual ESM/CJS.

## Generate a KEK

```bash
node -e "console.log(require('@mik3dev/auth-envelope').generateKek('aes-kw'))"   # { key }
node -e "console.log(require('@mik3dev/auth-envelope').generateKek('xwing'))"    # { secretKey, publicKey }
```

Values are base64url strings. Store the KEK (`key` or `secretKey`) in a secret manager or an environment variable, **never next to the sealed values**. Treat an X-Wing `publicKey` as restricted too: it cannot open values, but anyone holding it can seal values the secret key opens as genuine (see [Security model](#security-model)).

## Usage

```ts
import { createEnvelope } from '@mik3dev/auth-envelope';

const envelope = createEnvelope({
  keks: [{ id: 'k2', mode: 'aes-kw', key: process.env.KEK_K2!, current: true }],
});

// inside an async function (or an ES module with top-level await)
const sealed = await envelope.seal('my api secret', 'boot:api-key:billing'); // string | Uint8Array
const secret = await envelope.open(sealed, 'boot:api-key:billing'); // Buffer
secret.fill(0); // zero it when you are done with it
```

Boot example: open a sealed signing key and a sealed pepper inside async factories, then hand the plaintext to the modules. `seal` / `open` are async, so do this in `registerAsync` (or a provider's `useFactory`) rather than at module scope, which would need top-level await and therefore ESM.

With `@mik3dev/nestjs-auth`, `EnvelopeModule` (`@mik3dev/nestjs-auth/envelope`) and `PasswordModule` (`@mik3dev/nestjs-auth/password`) do this wiring for you (`inject: [ENVELOPE]`); see [the nestjs-auth README](../nestjs-auth/README.md#sealed-secrets-and-passwords-envelope-password). The hand-wired version:

```ts
import { Module } from '@nestjs/common';
import { createEnvelope } from '@mik3dev/auth-envelope';
import { createPasswordHasher } from '@mik3dev/auth-password';
import { AuthenticationModule, StaticKeyStore } from '@mik3dev/nestjs-auth';

const envelope = createEnvelope({
  keks: [{ id: 'k2', mode: 'aes-kw', key: process.env.KEK_K2!, current: true }],
});

export const PASSWORD_HASHER = Symbol('PASSWORD_HASHER');

@Module({
  imports: [
    AuthenticationModule.registerAsync({
      useFactory: async () => {
        const signingKey = await envelope.open(process.env.SIGNING_KEY_SEALED!, 'boot:signing-key:main');
        try {
          return {
            // The store imports the key here, so the bytes can be zeroed below.
            keyStore: await StaticKeyStore.create([{ privateKey: signingKey }]),
            issuer: 'https://auth.example.com',
            audience: 'api',
            accessTokenExpiresIn: '15m',
            refreshTokenExpiresIn: '7d',
          };
        } finally {
          signingKey.fill(0);
        }
      },
    }),
  ],
  providers: [
    {
      provide: PASSWORD_HASHER,
      useFactory: async () => {
        const pepper = await envelope.open(process.env.PEPPER_SEALED!, 'boot:password-pepper:p1'); // 32+ random bytes
        try {
          return createPasswordHasher({ peppers: [{ id: 'p1', secret: pepper, current: true }] });
        } finally {
          pepper.fill(0); // the hasher keeps its own copy
        }
      },
    },
  ],
})
export class AppModule {}
```

(`Buffer` is a `Uint8Array`; zero the buffers once the consumers have copied what they need. A string made with `toString` cannot be zeroed, so pass the bytes.)

### API

- `createEnvelope({ keks })` returns a frozen `{ seal, open, needsRewrap, rewrap }`.
- `seal(plaintext, context)`: fresh DEK and 12-byte iv per call, wrapped by the current KEK. Plaintext is 1 B to 65536 B; a string must be well-formed and is UTF-8 encoded without normalization.
- `open(sealed, context)`: returns a `Buffer`. **Every** failure (malformed, wrong context, tampered, unknown or seal-only kid, mode mismatch, bad base64url) throws `EnvelopeError` with the message `envelope open failed` and no `cause`.
- `needsRewrap(sealed)`: pure and non-throwing; `true` only when the value's kid is in the ring, is not the current KEK, matches the value's mode and can open (an `aes-kw` entry, or an `xwing` entry with its `secretKey`). `false` for garbage and for an unknown, seal-only or mode-mismatched kid: this ring could not rewrap such a value.
- `rewrap(sealed, context)`: opens, then seals again under the current KEK with a fresh DEK. It throws `EnvelopeError` like `open` (e.g. on a corrupt value or a wrong context).
- `generateKek(mode)`: see above. Typed per mode (`'aes-kw'` -> `{ key }`, `'xwing'` -> `{ secretKey, publicKey }`, a union mode -> the union).
- `EnvelopeError`.

### KEK options

| Entry | Fields |
|---|---|
| AES-KW | `{ id, mode: 'aes-kw', key }`: 32 bytes |
| X-Wing, can open and seal | `{ id, mode: 'xwing', secretKey }`: 32-byte seed |
| X-Wing, seal only | `{ id, mode: 'xwing', publicKey }`: 1216 bytes |

An all-zero `key` or `secretKey` (an unset or already-zeroed buffer) is rejected with `invalid envelope options`.

`id` matches `[A-Za-z0-9_-]{1,32}`. Keys are `Uint8Array` or canonical unpadded base64url. `keks` has 1 to 64 entries. Exactly one entry has `current: true` and the current one is used by `seal`. Ids are unique, no two entries share key material, and unknown option keys are rejected (even set to `undefined`); only own properties are read. A `publicKey` must have a valid ML-KEM-768 part and a canonical, not low-order X25519 part. Each `xwing` entry takes **either** `secretKey` (seal and open) **or** `publicKey` (seal only), never both: passing both throws `invalid envelope options`. `generateKek('xwing')` returns both so you can store them separately: the secret for the opener, the public key for seal-only services (give it only to services you trust to write values).

```ts
// service that only writes secrets
createEnvelope({ keks: [{ id: 'x1', mode: 'xwing', publicKey: PUBLIC_KEY, current: true }] });
// service that reads them
createEnvelope({ keks: [{ id: 'x1', mode: 'xwing', secretKey: SECRET_KEY, current: true }] });
```

A seal-only (public) KEK can seal but never open: a value whose kid names it fails to open. Option errors are the constant message `invalid envelope options`; no message ever contains a key, plaintext, context or sealed value.

### Context

`context` (1-256 printable ASCII characters, `0x20`-`0x7e`) is bound into the AAD but **not stored**. You must pass the same context to `open`. Use one per field and row, e.g. `"boot:password-pepper:p1"` or `"data:users.totp:42"`, so a sealed value copied to another row does not open; the purpose prefix (`boot:`, `data:`) keeps a value of one purpose from opening as another.

## Security model

- **X-Wing gives confidentiality, not sender authentication.** Anyone holding the `publicKey` can create a value that the secret key opens as genuine, so a party with the public key and write access to your database can substitute a stored secret (a TOTP secret, a pepper, a signing key) with one they chose. Do not publish the public key; keep it restricted to the services meant to write. Where substitution matters, use `aes-kw` (only holders of the secret KEK can seal) or integrity-protected storage.
- **The forgery risk lasts as long as the X-Wing secret key is in the opener's ring**, even after it stops being `current`: values sealed by a holder of the old public key still open. After rotating away from an `xwing` KEK and rewrapping, remove its entry from the ring.
- **No version binding, in both modes.** An older sealed value for the same row and context still opens, so someone with write access can roll a value back to an earlier one. If that matters, bind a version into the context (e.g. `"data:users.totp:42:v7"`) and keep the version where an attacker cannot change it.

## Format

`v1.<mode>.<kid>.<wrapped>.<iv>.<ct>`: base64url without padding, canonical (non-canonical encodings are rejected). `mode` is `aes-kw` or `xwing`. `ct` is AES-256-GCM ciphertext plus the 16-byte tag.

- DEK 32 B, iv 12 B. Wrapped DEK: 40 B for `aes-kw`; 1160 B for `xwing` (1120 B KEM ciphertext + 40 B AES-KW).
- AAD = UTF-8(`v1.<mode>.<kid>.<wrapped>`) `||` `0x00` `||` UTF-8(context), so the header, wrapped key and context are authenticated.
- `xwing`: the X-Wing shared secret goes through HKDF-SHA-256 (empty salt, info `mik3dev/auth-envelope v1 xwing`, 32 B) to get a key that AES-KW-wraps the DEK.
- Input length is checked before any base64url decoding.

Sealed size, for an `n`-byte plaintext and a `k`-character kid (`ceil` rounds up):

| Mode | Length (characters) | 1 B, kid of 2 | 65536 B, kid of 32 (max) |
|---|---|---|---|
| `aes-kw` | `83 + k + ceil(4 * (n + 16) / 3)` | 108 | 87518 |
| `xwing` | `1575 + k + ceil(4 * (n + 16) / 3)` | 1600 | 89010 |

`open` rejects any string longer than 89010 characters before parsing it.

## Rotation runbook

1. Generate a new KEK and add it to `keks` with `current: true`; remove `current` from the old one, but keep it in the ring.
2. Deploy. New seals use the new KEK; old values still open.
3. Migrate stored values: where `needsRewrap(v)` is true, store `await rewrap(v, context)`. `rewrap` throws `EnvelopeError` on a corrupt value or a wrong context, so catch per value and log the row instead of stopping the loop. A value whose kid is unknown, seal-only or of another mode in this ring returns `false` from `needsRewrap`: this ring cannot open it (or it is corrupt), so find it separately (e.g. by parsing the kid field) and rewrap it where its secret KEK is.
4. When nothing references the old kid, remove the old KEK. Removing it earlier makes those values fail to open. For an `xwing` KEK, remove it as soon as the migration is done (see [Security model](#security-model)).

A compromised KEK needs the values rewrapped **and** the underlying secrets rotated: rewrap does not change the plaintext.

## X-Wing status and interoperability

X-Wing here follows `draft-connolly-cfrg-xwing-kem-11`, an **individual** Internet-Draft (not adopted by any working group; KAT vectors from its appendix pin key generation and decapsulation). Node's encapsulate is not derandomizable, so encapsulation is covered by round trips only.

There is no final X-Wing standard yet. ML-KEM-768 + X25519 hybrids from other drafts or stacks (for example the CFRG hybrid KEM drafts or TLS key shares) are different constructions and are not assumed compatible with this format. The sealed format (HKDF + AES-KW over the KEM) is specific to this library and readable only by this package; no interoperability with any future standard is promised. `v1` values stay readable; a changed construction would ship as a new format version.

## Versioning

See [Versioning](https://github.com/mik3dev/nestjs-authentication-module#versioning): exported names, options and types are stable from `1.0.0` on, and later versions read the values sealed by earlier ones; error texts can change.

## Limits

- Plaintext 1 B to 65536 B. For bulk data use the DEK model yourself; this package is for secrets and small records.
- `seal` and `open` are async for API stability; the work is synchronous CPU.
- Memory is zeroed best effort (DEKs, derived keys, seeds); JavaScript gives no guarantee.
- No key storage, no KMS client: you supply the KEK.
