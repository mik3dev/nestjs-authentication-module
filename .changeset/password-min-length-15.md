---
"@mik3dev/auth-password": patch
---

Breaking since `1.0.0-alpha.3`: `checkPassword` asks for at least 15 characters by default, not 8. NIST SP 800-63B-4 requires 15 when the password is the only factor. For logins with a second factor, set `minLength: 8`. Existing hashes keep verifying.
