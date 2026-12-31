# Changesets

Release notes and version bumps are managed with [Changesets](https://github.com/changesets/changesets).

- Add a changeset with `pnpm changeset` for any change to a published package.
- The four packages (`auth-crypto`, `auth-envelope`, `auth-password`, `nestjs-auth`) are `fixed`: they always share one version (`1.0.0-alpha.N` while in pre mode, tag `alpha`).
- `examples/*` and `tests/*` are private and never versioned or published.
- Versions are applied by `pnpm version-packages`; publishing happens only through the manual `publish` workflow.
