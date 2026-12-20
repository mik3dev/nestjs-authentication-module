# @mik3dev/auth-envelope

> **Status: alpha.** The API will change before 1.0.

Framework-agnostic envelope encryption. Each value is encrypted with AES-256-GCM under a fresh random data key (DEK); the DEK is wrapped by a key-encryption key (KEK): AES-KW (RFC 3394) or the hybrid post-quantum X-Wing KEM (ML-KEM-768 + X25519). Zero runtime dependencies. It does not depend on NestJS or on the other `@mik3dev` packages.

Typical use: keep secrets (a JWT signing key, a password pepper, API credentials) encrypted at rest or in config, and `open` them once at boot.

## Installation

```bash
pnpm add @mik3dev/auth-envelope
```

Requires **Node >= 24.7.0** (ML-KEM in `node:crypto`). `createEnvelope` and `generateKek('xwing')` throw `@mik3dev/auth-envelope requires Node >= 24.7.0` on an older Node. Dual ESM/CJS.

## Generate a KEK

```bash
node -e "console.log(require('@mik3dev/auth-envelope').generateKek('aes-kw'))"   # { key }
node -e "console.log(require('@mik3dev/auth-envelope').generateKek('xwing'))"    # { secretKey, publicKey }
```

Values are base64url strings. Store the KEK (`key` or `secretKey`) in a secret manager or an environment variable, **never next to the sealed values**. An X-Wing `publicKey` is not secret.

## Usage

```ts
import { createEnvelope, generateKek } from '@mik3dev/auth-envelope';

const envelope = createEnvelope({
  keks: [{ id: 'k2', mode: 'aes-kw', key: process.env.KEK_K2!, current: true }],
});

const sealed = await envelope.seal(plaintext, 'pepper:p1'); // string | Uint8Array
const secret = await envelope.open(sealed, 'pepper:p1'); // Buffer
secret.fill(0); // zero it when you are done with it
```

Boot example: open a sealed signing key and a sealed pepper, then hand the plaintext to the modules.

```ts
const signingKey = await envelope.open(process.env.SIGNING_KEY_SEALED!, 'signing-key:main');
const pepper = await envelope.open(process.env.PEPPER_SEALED!, 'pepper:p1');

AuthenticationModule.register({ keys: [{ privateKey: signingKey.toString('utf8') }] /* ... */ });
createPasswordHasher({ peppers: [{ id: 'p1', secret: pepper, current: true }] });
```

(`Buffer` is a `Uint8Array`; zero the buffers once the consumers have copied what they need.)

### API

- `createEnvelope({ keks })` returns a frozen `{ seal, open, needsRewrap, rewrap }`.
- `seal(plaintext, context)`: fresh DEK and 12-byte iv per call, wrapped by the current KEK. Plaintext is 1 B to 65536 B; a string must be well-formed and is UTF-8 encoded without normalization.
- `open(sealed, context)`: returns a `Buffer`. **Every** failure (malformed, wrong context, tampered, unknown or seal-only kid, mode mismatch, bad base64url) throws `EnvelopeError` with the message `envelope open failed` and no `cause`.
- `needsRewrap(sealed)`: pure and non-throwing; `true` when the value's kid is not the current KEK, `false` for garbage.
- `rewrap(sealed, context)`: opens, then seals again under the current KEK with a fresh DEK.
- `generateKek(mode)`: see above.
- `EnvelopeError`.

### KEK options

| Entry | Fields |
|---|---|
| AES-KW | `{ id, mode: 'aes-kw', key }`: 32 bytes |
| X-Wing, can open and seal | `{ id, mode: 'xwing', secretKey }`: 32-byte seed |
| X-Wing, seal only | `{ id, mode: 'xwing', publicKey }`: 1216 bytes |

`id` matches `[A-Za-z0-9_-]{1,32}`. Keys are `Uint8Array` or canonical unpadded base64url. Exactly one entry has `current: true` and the current one is used by `seal`. Ids are unique, no two entries share key material, and unknown option keys are rejected (even set to `undefined`). A seal-only (public) KEK can seal but never open: a value whose kid names it fails to open. Option errors are the constant message `invalid envelope options`; no message ever contains a key, plaintext, context or sealed value.

### Context

`context` (1-256 printable ASCII characters, `0x20`-`0x7e`) is bound into the AAD but **not stored**. You must pass the same context to `open`. Use one per field and row, e.g. `"pepper:p1"` or `"user:42:totp"`, so a sealed value copied to another row does not open.

## Format

`v1.<mode>.<kid>.<wrapped>.<iv>.<ct>`: base64url without padding, canonical (non-canonical encodings are rejected). `mode` is `aes-kw` or `xwing`. `ct` is AES-256-GCM ciphertext plus the 16-byte tag.

- DEK 32 B, iv 12 B. Wrapped DEK: 40 B for `aes-kw`; 1160 B for `xwing` (1120 B KEM ciphertext + 40 B AES-KW).
- AAD = UTF-8(`v1.<mode>.<kid>.<wrapped>`) `||` `0x00` `||` UTF-8(context), so the header, wrapped key and context are authenticated.
- `xwing`: the X-Wing shared secret goes through HKDF-SHA-256 (empty salt, info `mik3dev/auth-envelope v1 xwing`, 32 B) to get a key that AES-KW-wraps the DEK.
- Input length is checked before any base64url decoding.

## Rotation runbook

1. Generate a new KEK and add it to `keks` with `current: true`; remove `current` from the old one, but keep it in the ring.
2. Deploy. New seals use the new KEK; old values still open.
3. Migrate stored values: where `needsRewrap(v)` is true, store `await rewrap(v, context)`.
4. When nothing references the old kid, remove the old KEK. Removing it earlier makes those values fail to open.

A compromised KEK needs the values rewrapped **and** the underlying secrets rotated: rewrap does not change the plaintext.

## X-Wing status and interoperability

X-Wing here follows `draft-connolly-cfrg-xwing-kem-11`, an **individual** Internet-Draft (not adopted by any working group; KAT vectors from its appendix pin key generation and decapsulation). Node's encapsulate is not derandomizable, so encapsulation is covered by round trips only.

The CFRG document `draft-irtf-cfrg-hybrid-kems` (version 12 when this was written) defines generic hybrid-KEM frameworks and does **not** specify X-Wing or an ML-KEM-768 + X25519 instantiation, so there is no final standard to track yet. If X-Wing or a CFRG MLKEM768-X25519 combiner is later standardized with a different construction, this package's `xwing` mode will not interoperate with it. Sealed values are in any case a library-specific format (HKDF + AES-KW on top of the KEM), readable only by this package. `v1` values stay readable; a changed construction would ship as a new format version.

## Limits

- Plaintext 1 B to 65536 B. For bulk data use the DEK model yourself; this package is for secrets and small records.
- `seal` and `open` are async for API stability; the work is synchronous CPU.
- Memory is zeroed best effort (DEKs, derived keys, seeds); JavaScript gives no guarantee.
- No key storage, no KMS client: you supply the KEK.
