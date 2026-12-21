import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { hasChangeset, needsChangeset } from './check-changeset.mjs';

const need = (files, branch = 'feat/x', author = 'mik3dev') =>
  needsChangeset({ files, branch, author }).required;

test('published source and manifests require a changeset', () => {
  assert.equal(need(['packages/auth-crypto/src/jwt.ts']), true);
  assert.equal(need(['packages/nestjs-auth/package.json']), true);
});

test('specs, tests, fixtures, readmes, docs and examples do not', () => {
  for (const f of [
    'packages/auth-crypto/src/jwt.spec.ts',
    'packages/auth-crypto/src/jwt.test.ts',
    'packages/nestjs-auth/src/__fixtures__/keys.ts',
    'packages/auth-password/README.md',
    'docs/x.md',
    'skills/nestjs-auth/SKILL.md',
    'skills/nestjs-auth/references/issuer.md',
    'examples/auth-server/src/main.ts',
  ]) {
    assert.equal(need([f]), false, f);
  }
});

test('release branch and renovate are exempt', () => {
  const f = ['packages/auth-crypto/package.json'];
  assert.equal(need(f, 'changeset-release/main', 'github-actions[bot]'), false);
  assert.equal(need(f, 'feat/x', 'renovate[bot]'), false);
});

test('a human on the release branch is not exempt', () => {
  assert.equal(need(['packages/auth-crypto/package.json'], 'changeset-release/main', 'mik3dev'), true);
});

test('every result carries a non-empty reason', () => {
  for (const files of [[], ['packages/auth-crypto/src/jwt.ts']]) {
    const { reason } = needsChangeset({ files, branch: 'a', author: 'b' });
    assert.equal(typeof reason, 'string');
    assert.ok(reason.length > 0);
  }
});

test('hasChangeset sees only added changeset markdown, not README or json', () => {
  assert.equal(hasChangeset(['.changeset/brave-cats.md']), true);
  assert.equal(hasChangeset(['.changeset/README.md', '.changeset/config.json', '.changeset/pre.json']), false);
  assert.equal(hasChangeset(['docs/x.md', '.changeset/nested/a.md']), false);
});

test('CLI without arguments exits 2', () => {
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('./check-changeset.mjs', import.meta.url))], {
    encoding: 'utf8',
  });
  assert.equal(r.status, 2);
});

const SCRIPT = fileURLToPath(new URL('./check-changeset.mjs', import.meta.url));
const MESSAGE =
  'this PR changes a published package; add a changeset (pnpm changeset) or an empty one (pnpm changeset --empty)';

function git(cwd, ...args) {
  return execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], {
    cwd,
    encoding: 'utf8',
  }).trim();
}

/** Repo with a base commit holding `base` files, then a head commit applying `change(dir)`. */
function runCli(base, change, { branch = 'feat/x', author = 'mik3dev' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'check-changeset-'));
  try {
    git(dir, 'init', '-q');
    for (const [f, c] of Object.entries(base)) put(dir, f, c);
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'base');
    const baseSha = git(dir, 'rev-parse', 'HEAD');
    change(dir);
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'head');
    return spawnSync(
      process.execPath,
      [SCRIPT, '--base', baseSha, '--head', 'HEAD', '--branch', branch, '--author', author],
      { cwd: dir, encoding: 'utf8' },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function put(dir, file, content) {
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  writeFileSync(join(dir, file), content);
}

test('main: exit 1 with the exact message when a changeset is missing', () => {
  const r = runCli({ 'README.md': 'a' }, (d) => put(d, 'packages/auth-crypto/src/jwt.ts', 'x'));
  assert.equal(r.status, 1);
  assert.equal(r.stderr.trim(), MESSAGE);
});

test('main: deleting a published file requires a changeset', () => {
  const r = runCli({ 'packages/auth-crypto/src/x.ts': 'x' }, (d) =>
    rmSync(join(d, 'packages/auth-crypto/src/x.ts')),
  );
  assert.equal(r.status, 1);
  assert.equal(r.stderr.trim(), MESSAGE);
});

test('main: exit 0 when a changeset is added', () => {
  const r = runCli({ 'README.md': 'a' }, (d) => {
    put(d, 'packages/auth-crypto/src/jwt.ts', 'x');
    put(d, '.changeset/brave-cats.md', '---\n---\n');
  });
  assert.equal(r.status, 0);
});

test('main: exit 0 for a README-only change', () => {
  const r = runCli({ 'README.md': 'a' }, (d) => put(d, 'README.md', 'b'));
  assert.equal(r.status, 0);
});
