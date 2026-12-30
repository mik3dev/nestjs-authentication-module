# @mik3dev/auth-password

## 1.0.0-alpha.8

No changes in this release.

## 1.0.0-alpha.7

No changes in this release.

## 1.0.0-alpha.6

### Patch Changes

- ad3cc7d: - New hasher option `maxQueue`: the most password hashes that may wait for a slot. One more call to `hash`, `verify` or `verifyDummy` rejects at once with the new `PasswordQueueFullError`, so an app can answer 503 instead of letting every login wait. Without the option nothing changes: the queue has no limit.
  - `@mik3dev/nestjs-auth/password` exports `PasswordQueueFullError` too. When the queue fills up after `verifyAndRehash` has verified the password, the login goes on without a `newHash`.

## 1.0.0-alpha.5

### Patch Changes

- 70639d4: - New export `DEFAULT_PASSWORD_POLICY` (`{ minLength: 15, maxLength: 64 }`), so messages and hints do not have to repeat the numbers.
  - Docs: a passphrase of 7 words or more can be longer than the default `maxLength`; the README example used 8. The login example now stores an upgraded hash only over the one it verified, so it cannot undo a password change made meanwhile.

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
