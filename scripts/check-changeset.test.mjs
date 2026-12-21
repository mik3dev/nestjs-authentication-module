import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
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
    'examples/auth-server/src/main.ts',
  ]) {
    assert.equal(need([f]), false, f);
  }
});

test('release branch and renovate are exempt', () => {
  const f = ['packages/auth-crypto/package.json'];
  assert.equal(need(f, 'changeset-release/main'), false);
  assert.equal(need(f, 'feat/x', 'renovate[bot]'), false);
});

test('every result carries a reason', () => {
  assert.equal(typeof needsChangeset({ files: [], branch: 'a', author: 'b' }).reason, 'string');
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
