# @mik3dev/auth-password

## 1.0.0-alpha.4

### Patch Changes

- b384896: `generatePassword` now rejects an `alphabet` whose symbols merge or swap under NFKC when they are next to each other, such as a letter plus a combining accent: NFKC changed those passwords, and many ended up shorter than the requested `length`. An `alphabet` now has at most 1024 unique symbols. `generatePassphrase` now rejects a `separator` that is not well-formed, which gave passphrases that could not be hashed. The defaults are not affected.
- 305aa9b: Breaking since `1.0.0-alpha.3`: `checkPassword` asks for at least 15 characters by default, not 8. NIST SP 800-63B-4 requires 15 when the password is the only factor. For logins with a second factor, set `minLength: 8`. Existing hashes keep verifying.

## 1.0.0-alpha.3

No changes in this release.

## 1.0.0-alpha.2

No changes in this release.

## 1.0.0-alpha.1

### Patch Changes

- 5e4013c: First alpha of the v1 revamp. JWT auth for NestJS 11 and 12 on `jose`, with a KeyStore, Ed25519 by default, opt-in ML-DSA-65 and `kid` rotation. Opaque rotating refresh tokens, access-token revocation, and native guards with `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`. New packages `@mik3dev/auth-password` (argon2id, policy, HIBP) and `@mik3dev/auth-envelope` (AES-KW / X-Wing envelope encryption), plus the `EnvelopeModule` / `PasswordModule` Nest subpaths.
