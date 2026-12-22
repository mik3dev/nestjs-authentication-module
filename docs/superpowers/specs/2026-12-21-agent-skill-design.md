# Agent skill for `@mik3dev/nestjs-auth` — design

Date: 2026-12-21. Status: approved by the owner in conversation; pending review of this document.

## Intent

Users of the library should get a correct integration when they ask a coding assistant to add auth to a
NestJS app. The library is new (no assistant has it in its training data) and security-critical, with rules an
assistant breaks silently (registering a module twice, `@Public()` next to `@Roles`, a Nest 11 gateway without
`@UseGuards(JwtAuthGuard)`, a cookie extractor without `allowedOrigins`, no `revokeAllSessions` after a role
change). One agent skill carries those rules and the how-to into the assistant.

Audience: developers integrating the published packages, using Claude Code first, Cursor and GitHub Copilot
next. Not the maintainers of this repo (that is `CLAUDE.md`).

## Goals

- One skill, `nestjs-auth`, installable with the Vercel skills CLI:
  `npx skills add mik3dev/nestjs-authentication-module` (all agents) or with `-a claude-code` etc.;
  pinnable to a release with `mik3dev/nestjs-authentication-module@v1.0.0-alpha.N`.
- A compact `SKILL.md` (target about 80 lines, hard cap 150) that loads cheaply and routes to references.
- References that document the whole public surface a user touches, written for an agent: steps, rules,
  exact option names, exact error messages; not marketing prose.
- Every TypeScript code block in the skill typechecks against the built `dist` in CI, so the skill cannot
  drift from the API unnoticed.

## Non-goals

- No `llms.txt`, no Claude Code plugin / marketplace entry, no `.cursor/rules` or Copilot instruction files:
  the skills CLI already installs one `SKILL.md` into those agents.
- Not shipped in the npm tarballs (`files` stays as is); no changeset needed for skill-only changes.
- No new library features or API changes.
- No translation: the skill is in English, like the library and its READMEs (owner's call accepted).

## Anti-goals

- A skill that teaches a wrong or outdated API. For a security library that is worse than no skill; hence
  the typecheck and the "facts come from the READMEs / source" rule below.
- A `SKILL.md` so long that the agent loads everything every time.
- Any key material, pepper, token or personal data in examples (examples generate keys at runtime or read env).

## Layout

```
skills/nestjs-auth/
  SKILL.md
  references/
    issuer.md
    resource-server.md
    routes-and-guards.md
    keys-and-rotation.md
    passwords.md
    envelope.md
    troubleshooting.md
```

The skills CLI discovers `skills/<name>/SKILL.md` at the repo root.

### `SKILL.md`

- Frontmatter: `name: nestjs-auth`; `description` that triggers when the user adds or changes
  authentication, JWT access tokens, sessions / refresh tokens, route protection, password hashing or sealed
  secrets in a NestJS app with `@mik3dev/nestjs-auth`, `@mik3dev/auth-crypto`, `@mik3dev/auth-password` or
  `@mik3dev/auth-envelope` (or asks to replace Passport / `@nestjs/jwt` / `nestjs-authentication-module`).
- Body, in this order:
  1. Which package for which need (issuer vs resource server vs both; `/password`, `/envelope` subpaths and
     their optional peers; Node floors: 22.12.0, 24.7.0 for password / envelope / ML-DSA-65).
  2. Non-negotiable rules (one line each): each module registered once per app; both modules are global and
     the global guard is on by default (routes are protected unless `@Public()`); `@Public()` never with
     `@Roles` / `@Scopes` / `@RequireAmr`; two-module apps use `@UseClientAuth()` / `@UseIssuerAuth()`;
     Nest 11 gateways need `@UseGuards(JwtAuthGuard)`; `revokeAllSessions` after role or password changes
     (session data is frozen at login); cookie extractor needs `allowedOrigins`; memory stores are
     single-process (production needs a shared `RefreshTokenStore` with atomic `consume`); rotation interval
     >= 15 min; never log or commit keys, peppers, tokens or passwords; never `HS*` / `none`.
  3. Reference index: one line per file saying when to read it.

### References (content sources)

Each reference is derived from the current READMEs and checked against the source; where they disagree, the
source wins and the README gets fixed in the same change.

| File | Covers | Main sources |
|---|---|---|
| `issuer.md` | `AuthenticationModule.register` / `registerAsync`, `issueSession` / `refreshSession` / `revokeSession` / `revokeAllSessions` / `revokeAccessToken`, refresh-token rotation and reuse detection, `RefreshTokenStore` / `TokenRevocationStore` contracts, logout window, JWKS endpoint | nestjs-auth README "Issuer", "Sessions", "Stores"; `examples/auth-server` |
| `resource-server.md` | `AuthenticationClientModule`, local `keys` vs `jwksUrl`, remote JWKS behaviour (https-only, cache, cooldown, fail-closed), `allowGenericTyp` and `audience` | README "Resource server", auth-crypto README "Remote JWKS"; `examples/resource-api` |
| `routes-and-guards.md` | global guard, `@Public` / `@Roles` / `@Scopes` / `@RequireAmr`, markers, `@CurrentUser`, `validateUser`, extractors, cookies + CSRF, HTTP / GraphQL / socket.io contexts, Nest 11 vs 12 differences | README "Protecting routes" and subsections |
| `keys-and-rotation.md` | algorithms (Ed25519 default), `keys` / `StaticKeyStore` / `MemoryKeyStore` / custom `KeyStore`, `kid`, key states, rotation runbook, ML-DSA-65 | README "Keys", auth-crypto README; `examples/auth-server/src/keys` |
| `passwords.md` | `PasswordModule`, `PasswordService.verifyAndRehash`, login flow with dummy verify, peppers (sealed), policy, HIBP fail-open, generators, `maxConcurrency` | README "PasswordModule", auth-password README |
| `envelope.md` | `EnvelopeModule`, `@InjectEnvelope`, KEK generation, aes-kw vs xwing, context strings, rewrap / rotation, threat model, sealed signing key | README "EnvelopeModule", auth-envelope README |
| `troubleshooting.md` | boot-time errors and warnings with their exact messages and the fix (duplicate registration, both global guards, removed options, `invalid claims`, Node / OpenSSL floor messages, cookie-without-origins warning, memory-store warning, Nest 11 gateway warning) | `options.validation.ts`, `single-registration.ts`, `boot-warnings.ts`, package READMEs |

Code blocks are minimal working snippets (imports included), not whole apps; they point to `examples/` for
full apps. A block that cannot typecheck standalone (e.g. shell, partial fragment) uses a non-`ts` fence or
the existing `<!-- snippet:skip -->` marker, sparingly.

## Checks (CI)

- **Snippet typecheck:** reuse `scripts/check-readme-snippets.mjs` (extract `ts` blocks -> `tsc --noEmit`
  against the built dist) for `skills/nestjs-auth/**/*.md`. The snippet test package must resolve
  `@mik3dev/auth-password` and `@mik3dev/auth-envelope` too (they are optional peers of `nestjs-auth`), so
  either `tests/readme-snippets` gains them or a sibling `tests/skill-snippets` package is added — builder's
  call; it must not change what `tests/compat-nest11` / `compat-nest12` resolve (those must keep both peers
  absent). Snippets from different files must not collide (unique output names per source file).
- **Frontmatter:** a `node --test` check under `pnpm test:scripts` that `skills/*/SKILL.md` starts with YAML
  frontmatter holding a `name` equal to its directory and a non-empty `description` (<= 1024 chars), that
  `SKILL.md` stays within the 150-line cap, and that every `references/...` link in `SKILL.md` resolves to an
  existing file and every file in `references/` is linked.
- **Hygiene:** `check-docs-hygiene.mjs` `isScanned` also covers `skills/**/*.md` (with a test).
- **Changeset rule:** `scripts/check-changeset.mjs` must not require a changeset for a PR touching only
  `skills/` (it only looks at `packages/*/src` and package.json today: confirm with a test).
- Optional, not required: `npx skills add ./ --list` smoke run by hand before merge to confirm discovery.

## Docs

- Root `README.md` gets a short "AI coding assistants" section: the install command, the pin-to-release form,
  which agents it supports (per the CLI), and a one-line note that the skills CLI sends install telemetry
  (repo, skill names, agents) to skills.sh for public repos.
- `CLAUDE.md` gets a line under "Release and docs": the skill lives in `skills/nestjs-auth`, its snippets are
  typechecked, and an API change that touches a documented behaviour updates the skill in the same PR.

## Approaches considered

1. **One skill `nestjs-auth` with references (chosen).** One install, rules stated once, progressive loading
   by topic. Cost: the description must be broad enough to trigger for all four packages.
2. Several task skills (`-issuer`, `-resource-server`, `-passwords`, `-envelope`). Sharper triggers, but the
   shared rules repeat in each and there are four things to keep in sync.
3. Other distribution (npm tarball, Claude Code plugin, `llms.txt` on Pages). Tarball is found without an
   install but no agent loads it as a skill; plugin is Claude-only; `llms.txt` needs a fetch. The Vercel CLI
   covers Claude Code, Cursor and Copilot with one format, which is what the owner wants.

## Calls made after review (designer's calls, owner may override)

- **README drift:** a README / source mismatch found while writing the skill is fixed in the same PR when it is
  a factual correction of a few lines; anything larger (a section rewrite, a behaviour question) is listed in
  the PR body and left for a follow-up. The skill always follows the source.
- **Error messages** in `troubleshooting.md` are copied verbatim from the source (they are what the user
  greps for); warnings likewise.
- **Snippet script:** changing `scripts/check-readme-snippets.mjs` and its tests is in scope: it gains a
  multi-file mode with output names prefixed by the source file, and an option to allow a file with zero `ts`
  blocks (skill references like `troubleshooting.md`). README mode keeps its current behaviour, including the
  `no ts snippets found` error.
- **Snippet package:** a new sibling `tests/skill-snippets` (Nest 12 ESM, injected `@mik3dev/nestjs-auth`
  plus `@mik3dev/auth-password` and `@mik3dev/auth-envelope`), not an extension of `tests/readme-snippets`.
  It is picked up by the existing `pnpm --filter "./tests/*"` CI step; `pnpm-lock.yaml` changes are expected.
  `pnpm test:compat` must still pass and the compat-nest11 / -nest12 "peers fail to resolve" tests stay green.
- **Changeset rule:** behaviour already correct (`PUBLISHED` only matches `packages/*/src` and package.json);
  add a test for a `skills/`-only change, no code change.
- **Frontmatter check:** tests both the real `skills/` tree and fixture cases in temp dirs (bad name, missing
  description, over-long file, dangling and unlinked reference).
- **Hygiene scope:** every `skills/**/*.md`, frontmatter and `references/` included.
- **Pinning:** release tags already exist (`v1.0.0-alpha.2` was created by `publish.yml`'s tag job), so the
  README documents the pinned form now, with `v1.0.0-alpha.2` as the example.
  Corrected in the final review: `v1.0.0-alpha.2` has no `skills/`, so the README shows `@<tag-or-sha>` (a
  release tag that includes the skill, or a full commit SHA).

## Left to the builder

- Exact wording, section order inside each reference, and how much of each README is restated vs linked.
- Whether snippets go in the existing `tests/readme-snippets` package or a new sibling package (constraints
  above).
- How the frontmatter check parses YAML (no new dependency; the frontmatter is two flat keys).
