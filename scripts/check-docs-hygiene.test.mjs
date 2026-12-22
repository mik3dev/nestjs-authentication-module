import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findEmails, findSecrets, isScanned } from './check-docs-hygiene.mjs';

test('findEmails flags real-looking addresses', () => {
  assert.deepEqual(findEmails('mail a@b.io'), ['a@b.io']);
});

test('findEmails allows example placeholders and noreply trailers', () => {
  for (const e of [
    'admin@example.com',
    'user@example.com',
    'x@example.org',
    'a@sub.example.com',
    'noreply@anthropic.com',
    'noreply@github.com',
  ]) {
    assert.deepEqual(findEmails(`contact ${e} now`), [], e);
  }
});

test('findEmails does not allow look-alike domains', () => {
  assert.deepEqual(findEmails('a@notexample.com'), ['a@notexample.com']);
  assert.deepEqual(findEmails('a@example.com.evil.io'), ['a@example.com.evil.io']);
});

test('findSecrets flags PEM headers', () => {
  assert.ok(findSecrets('-----BEGIN ' + 'PRIVATE KEY-----').length > 0);
  assert.ok(findSecrets('-----BEGIN ' + 'EC PRIVATE KEY-----').length > 0);
});

test('findSecrets flags npm and GitHub tokens', () => {
  assert.ok(findSecrets('npm_' + 'a'.repeat(36)).length > 0);
  assert.ok(findSecrets('ghp_' + 'a'.repeat(36)).length > 0);
  assert.ok(findSecrets('github_pat_' + 'A1'.repeat(30)).length > 0);
});

test('findSecrets flags a 43-char base64url run next to refresh/token', () => {
  const run = 'Ab1_-'.repeat(8) + 'Ab3';
  assert.equal(run.length, 43);
  assert.ok(findSecrets(`refresh_token: ${run}`).length > 0);
  assert.ok(findSecrets(`${run} token`).length > 0);
});

test('findSecrets ignores ordinary prose and lone 43-char runs', () => {
  assert.deepEqual(findSecrets('Refresh tokens are opaque.'), []);
  assert.deepEqual(findSecrets('x'.repeat(43)), []);
  assert.deepEqual(findSecrets('npm_short'), []);
});

test('isScanned covers root, docs, package and example markdown only', () => {
  for (const f of ['README.md', 'SECURITY.md', 'docs/a/b.md', 'packages/auth-crypto/README.md', 'examples/auth-server/README.md', 'examples/README.md']) {
    assert.equal(isScanned(f), true, f);
  }
  for (const f of ['scripts/x.mjs', 'packages/auth-crypto/src/a.md', 'node_modules/x/README.md', 'packages/auth-crypto/CHANGELOG.md.bak']) {
    assert.equal(isScanned(f), false, f);
  }
});

test('findEmails ignores package@version and user@ip text', () => {
  assert.deepEqual(findEmails('pnpm@12.29.0 and postgres://u:p@127.0.0.1:5432/db'), []);
});

test('isScanned covers changelogs, changesets and any .md case', () => {
  for (const f of ['packages/auth-crypto/CHANGELOG.md', '.changeset/v1-revamp.md', 'NOTICE.MD', 'docs/A.Md']) {
    assert.equal(isScanned(f), true, f);
  }
  assert.equal(isScanned('packages/auth-crypto/src/CHANGELOG.md'), false);
});

test('findSecrets flags JWT shape, PGP block and long npm tokens', () => {
  const seg = 'A1b2C3d4E5f6';
  assert.ok(findSecrets(['eyJ' + seg, 'eyJ' + seg, seg + seg].join('.')).length > 0);
  assert.ok(findSecrets('-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----').length > 0);
  assert.ok(findSecrets('npm_' + 'a'.repeat(40)).length > 0);
  assert.deepEqual(findSecrets('eyJ' + seg + '.eyJ...'), []);
});

test('findEmails handles Unicode local parts and domains', () => {
  assert.equal(findEmails('josé@correo.es').length, 1);
  assert.equal(findEmails('a@bücher.de').length, 1);
  assert.deepEqual(findEmails('josé@example.com'), []);
});

test('check-docs-hygiene scans from the repo root whatever the cwd', async () => {
  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const script = fileURLToPath(new URL('./check-docs-hygiene.mjs', import.meta.url));
  const root = fileURLToPath(new URL('..', import.meta.url));
  const fromRoot = spawnSync(process.execPath, [script], { cwd: root, encoding: 'utf8' });
  const fromSub = spawnSync(process.execPath, [script], { cwd: fileURLToPath(new URL('../docs', import.meta.url)), encoding: 'utf8' });
  assert.equal(fromRoot.status, 0, fromRoot.stderr);
  assert.equal(fromSub.status, 0, fromSub.stderr);
  assert.equal(fromSub.stdout, fromRoot.stdout);
});

test('isScanned covers skills markdown but not vendored dirs', () => {
  for (const f of ['skills/nestjs-auth/SKILL.md', 'skills/nestjs-auth/references/issuer.md']) {
    assert.equal(isScanned(f), true, f);
  }
  assert.equal(isScanned('skills/x/node_modules/a.md'), false);
  assert.equal(isScanned('skills/nestjs-auth/script.mjs'), false);
});
