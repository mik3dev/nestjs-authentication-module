# nestjs-auth agent skill Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One agent skill `skills/nestjs-auth` (compact `SKILL.md` + `references/`) installable with `npx skills add mik3dev/nestjs-authentication-module`, with CI checks that keep it accurate.

**Architecture:** Markdown skill at the repo root, outside `packages/` (not published to npm). Guardrails are `node --test` scripts under `scripts/` and a new `tests/skill-snippets` package that typechecks every `ts` block of the skill against the built `dist`.

**Tech Stack:** Node 24 (`source ~/.nvm/nvm.sh && nvm use 24`), pnpm workspace, `node:test`, TypeScript 6 `tsc --noEmit`, NestJS 12 ESM.

**Spec:** `docs/superpowers/specs/2026-12-21-agent-skill-design.md` (read it; its "Calls made after review" section is binding).

## Global Constraints

- Skill name `nestjs-auth`; path `skills/nestjs-auth/SKILL.md`; references in `skills/nestjs-auth/references/`: `issuer.md`, `resource-server.md`, `routes-and-guards.md`, `keys-and-rotation.md`, `passwords.md`, `envelope.md`, `troubleshooting.md`.
- `SKILL.md`: YAML frontmatter with only `name` and `description` (description 1-1024 chars); target ~80 lines, hard cap 150 lines.
- English. Agent-oriented: steps, rules, exact option names, exact error strings (copied verbatim from source).
- The source code is the authority. Small README fixes (a few lines) go in the same PR; larger mismatches are listed in the task report for the PR body.
- Never put key material, peppers, tokens, passwords or personal data in any file. Examples generate keys at runtime or read env.
- No new dependencies in `scripts/` (frontmatter parsed by hand: two flat keys).
- `tests/compat-nest11` / `compat-nest12` must keep `@mik3dev/auth-password` and `@mik3dev/auth-envelope` absent (their "fail to resolve" tests stay green).
- Never `--no-verify`. Conventional commits ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push.
- No changeset (nothing under `packages/*/src` or a package.json of a published package changes, except README fixes which need none).

## Review Focus

- A rule in `SKILL.md` or a reference that contradicts the source (wrong option name, wrong default, wrong error text): blocker.
- A `ts` block that is silently not typechecked (wrong fence, skip marker overused, file not in the glob).
- `tests/skill-snippets` leaking the optional peers into compat-nest11/12 resolution.
- Node 22 CI matrix trying to run `skill-snippets` (password / envelope need Node >= 24.7.0).
- Frontmatter check accepting a `SKILL.md` whose `name` differs from its directory or whose reference links dangle.

---

### Task 1: Guardrail scripts

**Files:**
- Modify: `scripts/check-docs-hygiene.mjs` (`isScanned`), its test file
- Modify: `scripts/check-changeset.test.mjs` (or the existing changeset test file)
- Create: `scripts/check-skills.mjs`, `scripts/check-skills.test.mjs`

**Interfaces:**
- Produces: `node scripts/check-skills.mjs` (CLI, exit 1 on failure, no file contents echoed) and exported `checkSkillDir(dir: string): string[]` (list of error strings, empty = ok).

- [ ] **Step 1:** Test first: `isScanned('skills/nestjs-auth/SKILL.md')` and `isScanned('skills/nestjs-auth/references/issuer.md')` are true; `isScanned('skills/x/node_modules/a.md')` false. Run `pnpm test:scripts`, expect FAIL.
- [ ] **Step 2:** Extend `isScanned` with `/^skills\/.+\.md$/i`. Expect PASS.
- [ ] **Step 3:** Changeset test: a changed-file list of only `skills/nestjs-auth/SKILL.md` needs no changeset. It should pass already (`PUBLISHED` regex); if it fails, stop and report.
- [ ] **Step 4:** `check-skills.test.mjs` with temp-dir fixtures, each asserting `checkSkillDir` returns a non-empty error list: no frontmatter; `name` != directory; empty description; description > 1024 chars; `SKILL.md` > 150 lines; a `references/x.md` link in `SKILL.md` to a missing file; a file in `references/` not linked from `SKILL.md`. Plus one valid fixture returning `[]`. Run, expect FAIL (module missing).
- [ ] **Step 5:** Implement `scripts/check-skills.mjs`: `checkSkillDir`, and `main()` that runs it on every `skills/*/` directory (repo root from `import.meta.url`), fails if `skills/` has no skill only once Task 3 exists (until then main may report 0 skills and exit 0; Task 3 adds the real-tree test). Expect PASS.
- [ ] **Step 6:** Add `node scripts/check-skills.mjs` next to `check-docs-hygiene.mjs` in `.github/workflows/ci.yml` (same job). Run `node scripts/check-workflows.mjs` and `actionlint .github/workflows/*.yml`; both pass.
- [ ] **Step 7:** Commit `test: guard the agent skill (hygiene, frontmatter, links)`.

### Task 2: Snippet typecheck for the skill

**Files:**
- Modify: `scripts/check-readme-snippets.mjs` and its tests
- Create: `tests/skill-snippets/package.json`, `tests/skill-snippets/tsconfig.json`, `tests/skill-snippets/src/.gitkeep` (or equivalent) 
- Modify: `.github/workflows/ci.yml` (Node 22 compat filter), `pnpm-lock.yaml`

**Interfaces:**
- Consumes: nothing from Task 1.
- Produces: `node scripts/check-readme-snippets.mjs --out <dir> [--allow-empty] <md...>`; README mode (single file, no flags) unchanged. Output files named `<sanitized-relative-source>-<n>.ts`.

- [ ] **Step 1:** Tests first: multi-file input writes distinct names per source; `--allow-empty` lets a file with zero `ts` blocks pass; without it the existing `no ts snippets found` error still throws; stale outputs in `--out` are removed; README mode output unchanged. Expect FAIL.
- [ ] **Step 2:** Implement. Expect PASS (`pnpm test:scripts`).
- [ ] **Step 3:** `tests/skill-snippets`: private, `"type": "module"`, deps `@mik3dev/nestjs-auth`, `@mik3dev/auth-password`, `@mik3dev/auth-envelope` (`workspace:*`, all `injected` in `dependenciesMeta`), `@nestjs/common` / `@nestjs/core` `^12.0.0`, `reflect-metadata`, `rxjs`; devDeps `@types/node` `^24.0.0`, `typescript` (same range as `tests/readme-snippets`). `test`: `node ../../scripts/check-readme-snippets.mjs --out src --allow-empty ../../skills/nestjs-auth/SKILL.md ../../skills/nestjs-auth/references/*.md && tsc --noEmit -p .`. tsconfig like `tests/readme-snippets`. Generated `src/*.ts` git-ignored.
- [ ] **Step 4:** Node 22 CI run (`ci.yml` line with `--filter "!auth-password-floor" ...`): add `--filter "!skill-snippets"`, following the existing pattern (echo line if the others have one). It runs in the 24.7.0 job like `compat-modules-*`; confirm that job's filter includes it, else add it.
- [ ] **Step 5:** `pnpm install` (lockfile updates, `minimumReleaseAge` respected). `pnpm build`. `pnpm --filter skill-snippets test` with no skill yet: must not fail on missing files (create `skills/nestjs-auth/SKILL.md` placeholder only if needed and say so; Task 3 replaces it). `pnpm test:compat` passes, including the peers-absent tests.
- [ ] **Step 6:** `node scripts/check-workflows.mjs`, actionlint. Commit `test: typecheck the agent skill snippets`.

### Task 3: SKILL.md

**Files:** Create `skills/nestjs-auth/SKILL.md`; modify `scripts/check-skills.test.mjs` (real-tree test).

- [ ] **Step 1:** Add the real-tree test: `checkSkillDir('skills/nestjs-auth')` returns `[]`. Expect FAIL (or fails on links until Task 4: allow references that exist; create empty-but-titled reference stubs now so links resolve, each Task 4 subtask fills one).
- [ ] **Step 2:** Write `SKILL.md` per spec "SKILL.md" section: frontmatter (`name: nestjs-auth`, broad `description` covering the four packages and replacing Passport / `@nestjs/jwt` / `nestjs-authentication-module`); 1) package chooser + Node floors (22.12.0; 24.7.0 for password, envelope, ML-DSA-65); 2) non-negotiable rules, one line each, exactly the list in the spec, each checked against source; 3) reference index, one line per file with when to read it.
- [ ] **Step 3:** `node scripts/check-skills.mjs`, `node scripts/check-docs-hygiene.mjs`, `pnpm --filter skill-snippets test` all pass. Commit `docs: add the nestjs-auth agent skill`.

### Task 4: References

**Files:** the seven `skills/nestjs-auth/references/*.md`; small README fixes allowed.

For each file, sources per the spec table. Each `ts` block is a minimal snippet with imports that typechecks (`pnpm build` first). Keys generated at runtime. Full apps linked to `examples/` by absolute GitHub URL (`https://github.com/mik3dev/nestjs-authentication-module/tree/main/examples/...`).

- [ ] **Step 1:** `issuer.md`, `resource-server.md`. Run `pnpm --filter skill-snippets test`. Commit.
- [ ] **Step 2:** `routes-and-guards.md`, `keys-and-rotation.md`. Same check. Commit.
- [ ] **Step 3:** `passwords.md`, `envelope.md`. Same check. Commit.
- [ ] **Step 4:** `troubleshooting.md`: each error / warning string copied verbatim (grep it in source and list file:line in the task report), with cause and fix. Commit.
- [ ] **Step 5:** Report README / source mismatches found: which were fixed, which deferred.

### Task 5: Docs and wiring

**Files:** `README.md`, `CLAUDE.md`.

- [ ] **Step 1:** Root `README.md` "AI coding assistants" section: `npx skills add mik3dev/nestjs-authentication-module`, `-a claude-code` example, pinned `mik3dev/nestjs-authentication-module@v1.0.0-alpha.2`, supported agents (Claude Code, Cursor, GitHub Copilot and others per the CLI), one line that the skills CLI sends install telemetry (repo, skill names, agents) to skills.sh. Any `ts` block there must typecheck (`tests/readme-snippets`).
- [ ] **Step 2:** `CLAUDE.md` "Release and docs": the skill lives in `skills/nestjs-auth`, snippets typechecked by `tests/skill-snippets`, `check-skills.mjs`; an API change that touches documented behaviour updates the skill in the same PR.
- [ ] **Step 3:** Manual smoke in the scratchpad (not the repo): `npx --yes skills add <repo path> --list` lists `nestjs-auth`. Record output in report. If the CLI asks to install or touches files outside the scratchpad, stop and report instead.
- [ ] **Step 4:** Hygiene, readme-snippets. Commit `docs: point users to the agent skill`.

### Task 6: Full verification

- [ ] **Step 1:** `pnpm lint && pnpm typecheck && pnpm test`, `pnpm test:scripts`, `pnpm build`, `pnpm --filter skill-snippets test`, `pnpm --filter readme-snippets test`, `pnpm test:compat`, `node scripts/check-docs-hygiene.mjs`, `node scripts/check-skills.mjs`, `node scripts/check-workflows.mjs`, actionlint. All green; outputs in the report.
