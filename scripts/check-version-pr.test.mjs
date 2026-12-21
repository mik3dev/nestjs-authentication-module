import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionPr, lockfileLinesOk, manifestChangeOk } from './check-version-pr.mjs';

const pkg = (version, over = {}) =>
  JSON.stringify({
    name: '@mik3dev/nestjs-auth',
    version,
    dependencies: { '@mik3dev/auth-crypto': 'workspace:^', jose: '^6.0.0' },
    peerDependencies: { '@mik3dev/auth-password': 'workspace:^', '@nestjs/core': '^11.0.0 || ^12.0.0' },
    scripts: { build: 'tsdown' },
    ...over,
  });

test('manifestChangeOk allows a version bump and internal range changes only', () => {
  assert.equal(manifestChangeOk(pkg('1.0.0-alpha.0'), pkg('1.0.0-alpha.1')), true);
  const internal = pkg('1.0.0-alpha.1', { dependencies: { '@mik3dev/auth-crypto': '^1.0.0-alpha.1', jose: '^6.0.0' } });
  assert.equal(manifestChangeOk(pkg('1.0.0-alpha.0'), internal), true);
});

test('manifestChangeOk refuses any other manifest change', () => {
  const before = pkg('1.0.0-alpha.0');
  for (const [what, after] of [
    ['a third-party range', pkg('1.0.0-alpha.1', { dependencies: { '@mik3dev/auth-crypto': 'workspace:^', jose: '^7.0.0' } })],
    ['a new dependency', pkg('1.0.0-alpha.1', { dependencies: { '@mik3dev/auth-crypto': 'workspace:^', jose: '^6.0.0', evil: '1.0.0' } })],
    ['a new internal dependency', pkg('1.0.0-alpha.1', { dependencies: { '@mik3dev/auth-crypto': 'workspace:^', '@mik3dev/auth-envelope': 'workspace:^', jose: '^6.0.0' } })],
    ['a removed internal dependency', pkg('1.0.0-alpha.1', { dependencies: { jose: '^6.0.0' } })],
    ['an internal range to another source', pkg('1.0.0-alpha.1', { dependencies: { '@mik3dev/auth-crypto': 'npm:evil@1.0.0', jose: '^6.0.0' } })],
    ['an internal range to a URL', pkg('1.0.0-alpha.1', { dependencies: { '@mik3dev/auth-crypto': 'https://evil.example/x.tgz', jose: '^6.0.0' } })],
    ['a script', pkg('1.0.0-alpha.1', { scripts: { build: 'tsdown', postinstall: 'node x' } })],
    ['a name', pkg('1.0.0-alpha.1', { name: '@mik3dev/other' })],
    ['a non-semver version', pkg('latest')],
    ['an exports change', pkg('1.0.0-alpha.1', { exports: './evil.js' })],
  ]) {
    assert.equal(manifestChangeOk(before, after), false, what);
  }
  assert.equal(manifestChangeOk(before, '{nope'), false);
  assert.equal(manifestChangeOk(null, pkg('1.0.0-alpha.1')), false);
});

test('lockfileLinesOk allows only workspace / link specifier and version lines', () => {
  assert.equal(lockfileLinesOk([]), true);
  assert.equal(lockfileLinesOk(['+        specifier: workspace:^', '-        version: link:../auth-crypto', '+        version: link:../auth-crypto']), true);
  for (const line of ['+  jose@6.0.1:', '+    resolution: {integrity: sha512-x}', '+        specifier: ^6.0.1', '+        version: 6.0.1', '+lockfileVersion: 9.1']) {
    assert.equal(lockfileLinesOk([line]), false, line);
  }
});

const files = (...entries) => entries.map(([status, path]) => ({ status, path }));
const deps = (over = {}) => ({
  before: () => pkg('1.0.0-alpha.0'),
  after: () => pkg('1.0.0-alpha.1'),
  lockLines: () => [],
  ...over,
});

test('checkVersionPr accepts versions, CHANGELOGs, .changeset and an unchanged-shape lockfile', () => {
  const changes = files(
    ['M', 'packages/nestjs-auth/package.json'],
    ['A', 'packages/nestjs-auth/CHANGELOG.md'],
    ['M', 'packages/auth-crypto/CHANGELOG.md'],
    ['D', '.changeset/v1-revamp.md'],
    ['A', '.changeset/pre/v1-revamp.md'],
    ['M', '.changeset/pre.json'],
    ['M', 'pnpm-lock.yaml'],
  );
  assert.deepEqual(checkVersionPr(changes, deps()), []);
});

test('checkVersionPr refuses any other path, and deleted manifests or CHANGELOGs', () => {
  for (const [status, path] of [
    ['M', 'packages/nestjs-auth/src/index.ts'],
    ['A', 'scripts/publish.mjs'],
    ['M', '.github/workflows/publish.yml'],
    ['M', 'package.json'],
    ['M', 'examples/auth-server/package.json'],
    ['A', 'packages/nestjs-auth/.npmrc'],
    ['D', 'packages/nestjs-auth/package.json'],
    ['D', 'packages/nestjs-auth/CHANGELOG.md'],
    ['A', 'packages/evil/package.json'],
    ['T', 'packages/nestjs-auth/CHANGELOG.md'],
  ]) {
    const v = checkVersionPr(files([status, path]), deps({ before: () => (status === 'A' ? null : pkg('1.0.0-alpha.0')) }));
    assert.ok(v.length > 0, `${status} ${path}`);
  }
});

test('checkVersionPr refuses a manifest or lockfile change beyond versions', () => {
  assert.ok(checkVersionPr(files(['M', 'packages/nestjs-auth/package.json']), deps({ after: () => pkg('1.0.0-alpha.1', { main: 'x.js' }) })).length > 0);
  assert.ok(checkVersionPr(files(['M', 'pnpm-lock.yaml']), deps({ lockLines: () => ['+  evil@1.0.0:'] })).length > 0);
});

test('check-version-pr CLI: usage, a release-shaped diff passes and a source change fails (real git)', () => {
  const script = fileURLToPath(new URL('./check-version-pr.mjs', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'version-pr-'));
  const git = (...args) => {
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  const cli = (...args) => spawnSync(process.execPath, [script, ...args], { cwd: dir, encoding: 'utf8' });
  try {
    git('init', '-q', '-b', 'main');
    git('config', 'user.name', 'test');
    git('config', 'user.email', 'test@example.com');
    git('config', 'commit.gpgsign', 'false');
    mkdirSync(join(dir, 'packages', 'nestjs-auth', 'src'), { recursive: true });
    mkdirSync(join(dir, '.changeset'));
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'package.json'), pkg('1.0.0-alpha.0'));
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'src', 'index.ts'), 'export {};\n');
    writeFileSync(join(dir, '.changeset', 'a.md'), "---\n'@mik3dev/nestjs-auth': patch\n---\n\nx\n");
    git('add', '-A');
    git('commit', '-q', '-m', 'base');
    const base = git('rev-parse', 'HEAD');
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'package.json'), pkg('1.0.0-alpha.1'));
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'CHANGELOG.md'), '# x\n');
    git('rm', '-q', '.changeset/a.md');
    git('add', '-A');
    git('commit', '-q', '-m', 'version');
    const good = git('rev-parse', 'HEAD');
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'src', 'index.ts'), 'export const evil = 1;\n');
    git('commit', '-q', '-am', 'sneak');
    const bad = git('rev-parse', 'HEAD');

    assert.equal(cli().status, 2);
    let r = cli('--base', base, '--head', good);
    assert.equal(r.status, 0, r.stderr);
    r = cli('--base', base, '--head', bad);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /packages\/nestjs-auth\/src\/index\.ts/);
    r = cli('--base', 'nope', '--head', good);
    assert.equal(r.status, 1);
    assert.equal(r.stderr.trim(), 'check-version-pr: could not diff the PR');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
