import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { changesetPathOk, checkVersionPr, lockfileChangeOk, manifestChangeOk, preStateChangeOk } from './check-version-pr.mjs';

const pkg = (version, over = {}) =>
  JSON.stringify({
    name: '@mik3dev/nestjs-auth',
    version,
    dependencies: { '@mik3dev/auth-crypto': 'workspace:^', jose: '^6.0.0' },
    peerDependencies: { '@mik3dev/auth-password': 'workspace:^', '@nestjs/core': '^11.0.0 || ^12.0.0' },
    scripts: { build: 'tsdown' },
    ...over,
  });

test('manifestChangeOk allows a version bump only', () => {
  assert.equal(manifestChangeOk(pkg('1.0.0-alpha.0'), pkg('1.0.0-alpha.1')), true);
});

test('manifestChangeOk refuses any change to a fixed-group dependency value (downgrade pin)', () => {
  const before = pkg('1.0.0-alpha.0');
  for (const [field, value] of [
    ['dependencies', '1.0.0-alpha.0'],
    ['dependencies', '^1.0.0-alpha.1'],
    ['dependencies', 'workspace:*'],
    ['dependencies', 'workspace:1.0.0-alpha.0'],
    ['peerDependencies', 'workspace:*'],
  ]) {
    const over = field === 'dependencies'
      ? { dependencies: { '@mik3dev/auth-crypto': value, jose: '^6.0.0' } }
      : { peerDependencies: { '@mik3dev/auth-password': value, '@nestjs/core': '^11.0.0 || ^12.0.0' } };
    assert.equal(manifestChangeOk(before, pkg('1.0.0-alpha.1', over)), false, `${field} ${value}`);
  }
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

const LOCK = (spec = 'workspace:*', link = '../auth-crypto', extra = '') => `lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      typescript:
        specifier: ^6.0.3
        version: 6.0.3

  packages/nestjs-auth:
    dependencies:
      '@mik3dev/auth-crypto':
        specifier: ${spec}
        version: link:${link}
      jose:
        specifier: ^6.0.0
        version: 6.0.1${extra}

packages:

  jose@6.0.1:
    resolution: {integrity: sha512-x}
`;

test('lockfileChangeOk: identical, or a fixed-group link line still resolving to its own package dir', () => {
  assert.equal(lockfileChangeOk(LOCK(), LOCK()), true);
  assert.equal(lockfileChangeOk(LOCK(), LOCK('workspace:*', '../../packages/auth-crypto')), true);
});

test('lockfileChangeOk refuses a fixed-group specifier change and a link to another package dir', () => {
  for (const [what, after] of [
    ['specifier workspace:^', LOCK('workspace:^')],
    ['specifier ^1.0.0-alpha.1', LOCK('^1.0.0-alpha.1')],
    ['specifier 1.0.0-alpha.0', LOCK('1.0.0-alpha.0')],
    ['link to auth-envelope', LOCK('workspace:*', '../auth-envelope')],
    ['link to auth-password', LOCK('workspace:*', '../auth-password')],
    ['link to nestjs-auth itself', LOCK('workspace:*', '.')],
  ]) {
    assert.equal(lockfileChangeOk(LOCK(), after), false, what);
  }
});

test('lockfileChangeOk refuses anything else', () => {
  for (const [what, after] of [
    ['a third-party specifier', LOCK().replace('specifier: ^6.0.0', 'specifier: ^6.0.2')],
    ['a third-party version', LOCK().replace('version: 6.0.1', 'version: 6.0.2')],
    ['an integrity outside importers', LOCK().replace('sha512-x', 'sha512-y')],
    ['an added line', LOCK('workspace:*', '../auth-crypto', '\n      evil:\n        specifier: 1.0.0\n        version: 1.0.0')],
    ['an internal specifier to another source', LOCK('npm:evil@1.0.0')],
    ['an absolute link', LOCK('workspace:*', '/tmp/evil')],
    ['a link out of the workspace', LOCK('workspace:*', '../../../evil')],
    ['a link to another workspace dir', LOCK('workspace:*', '../../examples/auth-server')],
    ['a link to a non-group package dir', LOCK('workspace:*', '../evil')],
    ['a version that is not a link', LOCK().replace('version: link:../auth-crypto', 'version: 1.0.0-alpha.1')],
    ['the lockfile version', LOCK().replace("lockfileVersion: '9.0'", "lockfileVersion: '9.1'")],
  ]) {
    assert.equal(lockfileChangeOk(LOCK(), after), false, what);
  }
  assert.equal(lockfileChangeOk(null, LOCK()), false);
});

test('changesetPathOk: delete consumed changesets, add / modify .changeset/pre/*.md, nothing else', () => {
  for (const [status, path] of [['D', '.changeset/v1-revamp.md'], ['A', '.changeset/pre/v1-revamp.md'], ['M', '.changeset/pre/v1-revamp.md']]) {
    assert.equal(changesetPathOk(status, path), true, `${status} ${path}`);
  }
  for (const [status, path] of [
    ['M', '.changeset/config.json'],
    ['A', '.changeset/evil.md'],
    ['M', '.changeset/x.md'],
    ['D', '.changeset/README.md'],
    ['M', '.changeset/README.md'],
    ['A', '.changeset/evil.json'],
    ['A', '.changeset/pre/evil.json'],
    ['A', '.changeset/pre/a/b.md'],
    ['D', '.changeset/pre.json'],
    ['A', '.changeset/pre.json'],
  ]) {
    assert.equal(changesetPathOk(status, path), false, `${status} ${path}`);
  }
});

test('preStateChangeOk: mode and tag fixed, only changesets / initialVersions may change', () => {
  const pre = (o = {}) => JSON.stringify({ mode: 'pre', tag: 'alpha', initialVersions: {}, changesets: [], ...o });
  assert.equal(preStateChangeOk(pre(), pre({ changesets: ['v1-revamp'] })), true);
  assert.equal(preStateChangeOk(pre(), pre({ initialVersions: { '@mik3dev/auth-crypto': '1.0.0-alpha.0' } })), true);
  for (const after of [pre({ mode: 'exit' }), pre({ tag: 'beta' }), pre({ extra: 1 }), JSON.stringify({ mode: 'pre' }), '{nope', pre({ changesets: 'x' })]) {
    assert.equal(preStateChangeOk(pre(), after), false, after);
  }
});

const MODES = { A: ['000000', '100644'], D: ['100644', '000000'] };
const files = (...entries) =>
  entries.map(([status, path, oldMode, newMode]) => {
    const [o, n] = MODES[status] ?? ['100644', '100644'];
    return { status, path, oldMode: oldMode ?? o, newMode: newMode ?? n };
  });
const deps = (over = {}) => ({
  before: (p) => (p === 'pnpm-lock.yaml' ? LOCK() : p === '.changeset/pre.json' ? '{"mode":"pre","tag":"alpha"}' : pkg('1.0.0-alpha.0')),
  after: (p) => (p === 'pnpm-lock.yaml' ? LOCK('workspace:*', '../../packages/auth-crypto') : p === '.changeset/pre.json' ? '{"mode":"pre","tag":"alpha","changesets":["a"]}' : pkg('1.0.0-alpha.1')),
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

test('checkVersionPr refuses every .github/ change with its own message', () => {
  for (const [status, path] of [['M', '.github/workflows/ci.yml'], ['A', '.github/CODEOWNERS'], ['D', '.github/workflows/publish.yml']]) {
    const v = checkVersionPr(files([status, path]), deps());
    assert.deepEqual(v, [`${path}: .github/ changes are never allowed in a Version Packages PR`]);
  }
});

test('checkVersionPr requires mode 100644 blobs: no symlink, gitlink, executable bit or mode-only change', () => {
  for (const [status, path, oldMode, newMode] of [
    ['A', 'packages/nestjs-auth/CHANGELOG.md', '000000', '120000'],
    ['A', 'packages/nestjs-auth/CHANGELOG.md', '000000', '160000'],
    ['A', 'packages/nestjs-auth/CHANGELOG.md', '000000', '100755'],
    ['M', 'packages/nestjs-auth/package.json', '100644', '100755'],
    ['M', 'packages/nestjs-auth/CHANGELOG.md', '100755', '100644'],
    ['T', 'packages/nestjs-auth/CHANGELOG.md', '100644', '120000'],
    ['D', '.changeset/v1-revamp.md', '120000', '000000'],
    ['A', '.changeset/pre/v1-revamp.md', '000000', '120000'],
  ]) {
    const v = checkVersionPr(files([status, path, oldMode, newMode]), deps({ before: () => (status === 'A' ? null : pkg('1.0.0-alpha.0')) }));
    assert.ok(v.some((m) => m.includes('mode 100644')), `${status} ${path} ${oldMode}->${newMode}: ${v}`);
  }
  assert.ok(checkVersionPr([{ status: 'M', path: 'packages/nestjs-auth/CHANGELOG.md' }], deps()).length > 0, 'missing modes fail closed');
});

test('checkVersionPr refuses a manifest or lockfile change beyond versions', () => {
  assert.ok(checkVersionPr(files(['M', 'packages/nestjs-auth/package.json']), deps({ after: () => pkg('1.0.0-alpha.1', { main: 'x.js' }) })).length > 0);
  assert.ok(checkVersionPr(files(['M', 'pnpm-lock.yaml']), deps({ after: () => LOCK().replace('version: 6.0.1', 'version: 6.0.2') })).length > 0);
  assert.ok(checkVersionPr(files(['M', '.changeset/pre.json']), deps({ after: () => '{"mode":"exit","tag":"alpha"}' })).length > 0);
  assert.ok(checkVersionPr(files(['M', '.changeset/config.json']), deps()).length > 0);
});

const PRE_STATE_DELETIONS = files(['D', '.changeset/pre.json'], ['D', '.changeset/pre/v1-revamp.md'], ['D', '.changeset/pre/jose-6-3-1.md']);
/** deps whose base revision has this pre.json text (null = no file) and whose PR head has `after` (null = deleted). */
const preDeps = (before, after = null) => deps({ before: (p) => (p === '.changeset/pre.json' ? before : pkg('1.0.0-alpha.3')), after: (p) => (p === '.changeset/pre.json' ? after : pkg('1.0.0')) });

test('checkVersionPr accepts the 1.0.0 PR that deletes the pre state once the base is in exit mode', () => {
  const changes = [...PRE_STATE_DELETIONS, ...files(['M', 'packages/nestjs-auth/package.json'], ['M', 'packages/nestjs-auth/CHANGELOG.md'], ['D', '.changeset/new-fix.md'])];
  assert.deepEqual(checkVersionPr(changes, preDeps('{"mode":"exit","tag":"alpha"}')), []);
});

test('checkVersionPr refuses deleting the pre state unless the base itself is in exit mode', () => {
  for (const [what, before, after] of [
    ['base in pre mode', '{"mode":"pre","tag":"alpha"}', null],
    ['only the PR switches to exit', '{"mode":"pre","tag":"alpha"}', '{"mode":"exit","tag":"alpha"}'],
    ['no pre.json on the base', null, null],
    ['unparsable pre.json on the base', '{nope', null],
  ]) {
    const v = checkVersionPr(PRE_STATE_DELETIONS, preDeps(before, after));
    assert.equal(v.length, PRE_STATE_DELETIONS.length, `${what}: ${v}`);
  }
});

test('checkVersionPr in exit mode still refuses any other .changeset change', () => {
  const exit = preDeps('{"mode":"exit","tag":"alpha"}');
  for (const entry of [
    ['D', '.changeset/config.json'],
    ['D', '.changeset/README.md'],
    ['D', '.changeset/pre/evil.json'],
    ['D', '.changeset/pre/a/b.md'],
    ['D', '.changeset/pre.json', '120000', '000000'],
    ['M', '.changeset/pre.json'],
  ]) {
    assert.equal(checkVersionPr(files(entry), exit).length, 1, entry.join(' '));
  }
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
    git('reset', '-q', '--hard', good);
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'CHANGELOG.md'), '# x\n## 1.0.0-alpha.1\n');
    chmodSync(join(dir, 'packages', 'nestjs-auth', 'package.json'), 0o755);
    git('commit', '-q', '-am', 'chmod');
    r = cli('--base', base, '--head', git('rev-parse', 'HEAD'));
    assert.equal(r.status, 1);
    assert.match(r.stderr, /packages\/nestjs-auth\/package\.json: must stay a mode 100644 file/);
    git('reset', '-q', '--hard', good);
    git('rm', '-q', 'packages/nestjs-auth/CHANGELOG.md');
    symlinkSync('package.json', join(dir, 'packages', 'nestjs-auth', 'CHANGELOG.md'));
    git('add', '-A');
    git('commit', '-q', '-m', 'symlink');
    r = cli('--base', base, '--head', git('rev-parse', 'HEAD'));
    assert.equal(r.status, 1);
    assert.match(r.stderr, /packages\/nestjs-auth\/CHANGELOG\.md: must stay a mode 100644 file/);
    r = cli('--base', 'nope', '--head', good);
    assert.equal(r.status, 1);
    assert.equal(r.stderr.trim(), 'check-version-pr: could not diff the PR');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** The `run: |` body of ci.yml's version-pr job, dedented. */
function ciStep() {
  const lines = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8').split('\n');
  const job = lines.findIndex((l) => /^ {2}version-pr:\s*$/.test(l));
  const start = lines.findIndex((l, i) => i > job && /^ {6}- run: \|\s*$/.test(l));
  const body = [];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() !== '' && !l.startsWith('          ')) break;
    body.push(l.slice(10));
  }
  return body.join('\n');
}

test('ci.yml version-pr step runs the base revision copy and fails closed without one (real git)', () => {
  const real = readFileSync(new URL('./check-version-pr.mjs', import.meta.url), 'utf8');
  const dir = mkdtempSync(join(tmpdir(), 'version-pr-ci-'));
  const tmp = mkdtempSync(join(tmpdir(), 'version-pr-tmp-'));
  const git = (...args) => {
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  const commit = (msg) => {
    git('add', '-A');
    git('commit', '-q', '-m', msg);
    return git('rev-parse', 'HEAD');
  };
  const step = (base, head) =>
    spawnSync('bash', ['-c', ciStep()], { cwd: dir, encoding: 'utf8', env: { PATH: process.env.PATH, BASE_SHA: base, HEAD_SHA: head, RUNNER_TEMP: tmp } });
  try {
    git('init', '-q', '-b', 'main');
    git('config', 'user.name', 'test');
    git('config', 'user.email', 'test@example.com');
    git('config', 'commit.gpgsign', 'false');
    mkdirSync(join(dir, 'packages', 'nestjs-auth', 'src'), { recursive: true });
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'src', 'index.ts'), 'export {};\n');
    const bare = commit('no script');
    mkdirSync(join(dir, 'scripts'));
    writeFileSync(join(dir, 'scripts', 'check-version-pr.mjs'), real);
    const base = commit('script');
    // the PR rewrites the check to always pass and sneaks in a source change
    writeFileSync(join(dir, 'scripts', 'check-version-pr.mjs'), 'process.exit(0);\n');
    writeFileSync(join(dir, 'packages', 'nestjs-auth', 'src', 'index.ts'), 'export const evil = 1;\n');
    const head = commit('sneak');

    let r = step(base, head);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /not allowed in a Version Packages PR/);
    r = step(bare, head);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /missing on the base revision/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(tmp, { recursive: true, force: true });
  }
});
