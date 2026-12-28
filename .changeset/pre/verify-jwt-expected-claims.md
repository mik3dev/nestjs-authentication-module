---
"@mik3dev/auth-crypto": patch
---

`verifyJwt` checks the options that decide what it accepts, and throws a `KeyError` when one is wrong. Before, these values, which TypeScript refuses but which can arrive from JavaScript or behind a cast, accepted tokens they should not:

- `issuer` or `audience` `undefined`, for example an environment variable that is not set: that check was skipped.
- `typ: null`: that check was skipped.
- `clockToleranceSec` as a string: `'1y'` accepted tokens that had expired up to a year before.

The Nest modules were not affected, since they validate their options at boot.

`audience` also accepts a list, where one match is enough. The type `VerifyOptions['audience']` is now `string | readonly string[]`.
