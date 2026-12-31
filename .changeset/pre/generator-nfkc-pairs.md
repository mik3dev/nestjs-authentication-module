---
"@mik3dev/auth-password": patch
---

`generatePassword` now rejects an `alphabet` whose symbols merge or swap under NFKC when they are next to each other, such as a letter plus a combining accent: NFKC changed those passwords, and many ended up shorter than the requested `length`. An `alphabet` now has at most 1024 unique symbols. `generatePassphrase` now rejects a `separator` that is not well-formed, which gave passphrases that could not be hashed. The defaults are not affected.
