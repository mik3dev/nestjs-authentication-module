---
"@mik3dev/auth-password": patch
---

- New export `DEFAULT_PASSWORD_POLICY` (`{ minLength: 15, maxLength: 64 }`), so messages and hints do not have to repeat the numbers.
- Docs: a passphrase of 7 words or more can be longer than the default `maxLength`; the README example used 8. The login example now stores an upgraded hash only over the one it verified, so it cannot undo a password change made meanwhile.
