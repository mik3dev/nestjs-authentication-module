// End-to-end tests of the publish.mjs CLI (main, readRepo, packInto, the npm wiring) against a fixture repo in a
// temp dir, with stub `pnpm` / `npm` executables first on PATH. No network, nothing published.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const DIRS = { 'auth-crypto': 'auth-crypto', 'auth-password': 'auth-password', 'auth-envelope': 'auth-envelope', 'nestjs-auth': 'nestjs-auth' };
const VERSION = '1.0.0-alpha.1';
const REGISTRY = '--registry=https://registry.npmjs.org/';

/** Stub pnpm: `pnpm pack --pack-destination <dir>` writes a real tarball of the cwd package.json. */
const PNPM_STUB = `#!/usr/bin/env node
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const args = process.argv.slice(2);
if (args[0] !== 'pack') process.exit(9);
const dest = args[args.indexOf('--pack-destination') + 1];
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'stub-pack-'));
fs.mkdirSync(path.join(stage, 'package'));
fs.writeFileSync(path.join(stage, 'package', 'package.json'), JSON.stringify(pkg));
const file = pkg.name.replace('@', '').replace('/', '-') + '-' + pkg.version + '.tgz';
execFileSync('tar', ['-czf', path.join(dest, file), '-C', stage, 'package']);
fs.rmSync(stage, { recursive: true, force: true });
`;

/**
 * Stub npm: --version prints NPM_STUB_VERSION; every call is appended to NPM_STUB_LOG (one JSON array per line);
 * view answers from NPM_STUB_VIEW (JSON: "<spec> <field>[ fresh]" -> stdout, missing = E404); publish fails for
 * the tarball names in NPM_STUB_FAIL.
 */
const NPM_STUB = `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args[0] === '--version') { process.stdout.write((process.env.NPM_STUB_VERSION || '11.6.2') + '\\n'); process.exit(0); }
fs.appendFileSync(process.env.NPM_STUB_LOG, JSON.stringify(args) + '\\n');
if (args[0] === 'view') {
  const view = JSON.parse(process.env.NPM_STUB_VIEW || '{}');
  const key = args[1] + ' ' + args[2] + (args.includes('--prefer-online') ? ' fresh' : '');
  const out = view[key] ?? view[args[1] + ' ' + args[2]];
  if (out === undefined) { process.stderr.write('npm error code E404\\n'); process.exit(1); }
  process.stdout.write(out + '\\n');
  process.exit(0);
}
if (args[0] === 'publish') {
  const fail = (process.env.NPM_STUB_FAIL || '').split(',').filter(Boolean);
  if (fail.some((f) => args[1].endsWith(f))) { process.stderr.write('npm error code E403\\n'); process.exit(1); }
  process.exit(0);
}
process.exit(9);
`;

/** A fixture repo (scripts copied, four packages at `version`, pre mode) plus a bin dir with the stubs. */
function fixture({ pre = '{"mode":"pre","tag":"alpha"}', changesets = {}, skipPkg, version = VERSION } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'publish-cli-'));
  mkdirSync(join(root, 'scripts'));
  for (const f of ['publish.mjs', 'check-pack.mjs']) copyFileSync(join(HERE, f), join(root, 'scripts', f));
  mkdirSync(join(root, '.changeset'));
  writeFileSync(join(root, '.changeset', 'README.md'), '# Changesets\n');
  writeFileSync(join(root, '.changeset', 'config.json'), '{}\n');
  if (pre !== null) writeFileSync(join(root, '.changeset', 'pre.json'), pre);
  for (const [name, text] of Object.entries(changesets)) writeFileSync(join(root, '.changeset', name), text);
  for (const dir of Object.values(DIRS)) {
    mkdirSync(join(root, 'packages', dir), { recursive: true });
    if (dir === skipPkg) continue;
    const manifest = { name: `@mik3dev/${dir}`, version, publishConfig: { access: 'public', provenance: true } };
    writeFileSync(join(root, 'packages', dir, 'package.json'), JSON.stringify(manifest));
  }
  const bin = join(root, 'bin');
  mkdirSync(bin);
  for (const [name, body] of [['pnpm', PNPM_STUB], ['npm', NPM_STUB]]) {
    writeFileSync(join(bin, name), body);
    chmodSync(join(bin, name), 0o755);
  }
  return { root, bin, log: join(root, 'npm.log'), cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

/** Runs the fixture's publish.mjs with a minimal env (no inherited npm_config_* / GITHUB_ACTIONS). */
function run(fx, args, env = {}) {
  const r = spawnSync(process.execPath, [join(fx.root, 'scripts', 'publish.mjs'), ...args], {
    cwd: fx.root,
    encoding: 'utf8',
    env: { PATH: `${fx.bin}:${process.env.PATH}`, HOME: fx.root, NPM_STUB_LOG: fx.log, ...env },
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

const npmCalls = (fx) => {
  try {
    return readFileSync(fx.log, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  } catch {
    return [];
  }
};
const noStack = (out) => assert.doesNotMatch(out, /\n\s+at |Error:|node:internal/, out);
const sha256 = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const sri = (p) => `sha512-${createHash('sha512').update(readFileSync(p)).digest('base64')}`;

function withFixture(name, opts, fn) {
  test(name, () => {
    const fx = fixture(opts);
    try {
      fn(fx);
    } finally {
      fx.cleanup();
    }
  });
}

withFixture('cli: no or bad arguments print the usage and exit 2', {}, (fx) => {
  for (const args of [[], ['--bogus'], ['--pack-only']]) {
    const r = run(fx, args);
    assert.equal(r.status, 2, args.join(' '));
    assert.match(r.out, /^usage: publish\.mjs/);
  }
});

withFixture('cli: --dry-run on a clean pre-mode tree plans the four and exits 0', {}, (fx) => {
  const r = run(fx, ['--dry-run']);
  assert.equal(r.status, 0, r.out);
  assert.equal(r.out.match(/would publish/g).length, 4);
  assert.deepEqual(npmCalls(fx), []);
});

withFixture('cli: --dry-run ignores an empty changeset', { changesets: { 'quiet.md': '---\n---\n' } }, (fx) => {
  assert.equal(run(fx, ['--dry-run']).status, 0);
});

withFixture('cli: --dry-run refuses a pending changeset', { changesets: { 'x.md': "---\n'@mik3dev/auth-crypto': patch\n---\n\nx\n" } }, (fx) => {
  const r = run(fx, ['--dry-run']);
  assert.equal(r.status, 1);
  assert.match(r.out, /pending changesets.*x\.md/);
});

for (const [what, opts] of [
  ['an unparsable pre.json', { pre: '{nope' }],
  ['a missing package.json', { skipPkg: 'auth-envelope' }],
]) {
  withFixture(`cli: ${what} is one constant line, no stack`, opts, (fx) => {
    const r = run(fx, ['--dry-run']);
    assert.equal(r.status, 1);
    assert.equal(r.out.trim(), 'release: cannot read the repository state');
    noStack(r.out);
  });
}

withFixture('cli: --pack-only refuses a non-empty output directory', {}, (fx) => {
  const out = join(fx.root, 'out');
  mkdirSync(out);
  writeFileSync(join(out, 'x'), '');
  const r = run(fx, ['--pack-only', out]);
  assert.equal(r.status, 1);
  assert.match(r.out, /needs an empty output directory/);
});

withFixture('cli: --pack-only with an unusable output path is one constant line, no stack', {}, (fx) => {
  writeFileSync(join(fx.root, 'file'), '');
  for (const dir of ['', join(fx.root, 'file')]) {
    const r = run(fx, ['--pack-only', dir]);
    assert.equal(r.status, 1, dir);
    assert.equal(r.out.trim(), 'release: cannot create the output directory');
    noStack(r.out);
  }
});

withFixture('cli: --pack-only packs the four in order and writes a plan with their sha256', {}, (fx) => {
  const out = join(fx.root, 'out');
  const r = run(fx, ['--pack-only', out]);
  assert.equal(r.status, 0, r.out);
  const plan = JSON.parse(readFileSync(join(out, 'release-plan.json'), 'utf8'));
  assert.deepEqual(plan.map((p) => p.name), ['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth']);
  for (const p of plan) {
    assert.equal(p.version, VERSION);
    assert.equal(p.sha256, sha256(join(out, p.file)));
  }
  assert.equal(readdirSync(out).length, 5);
});

/** Packs into <root>/release with the stubs, as the gate job does. */
function packed(fx) {
  const dir = join(fx.root, 'release');
  assert.equal(run(fx, ['--pack-only', dir]).status, 0);
  return { dir, plan: JSON.parse(readFileSync(join(dir, 'release-plan.json'), 'utf8')) };
}

withFixture('cli: --publish-dir without a plan exits 1', {}, (fx) => {
  mkdirSync(join(fx.root, 'release'));
  const r = run(fx, ['--publish-dir', join(fx.root, 'release')], { GITHUB_ACTIONS: 'true' });
  assert.equal(r.status, 1);
  assert.match(r.out, /cannot read release-plan\.json/);
});

withFixture('cli: --publish-dir outside GitHub Actions publishes nothing', {}, (fx) => {
  const { dir } = packed(fx);
  const r = run(fx, ['--publish-dir', dir]);
  assert.equal(r.status, 1);
  assert.match(r.out, /only from the publish\.yml workflow/);
  assert.deepEqual(npmCalls(fx), []);
});

withFixture('cli: --publish-dir refuses a registry override in the environment', {}, (fx) => {
  const { dir } = packed(fx);
  const r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true', npm_config_registry: 'https://evil.example/' });
  assert.equal(r.status, 1);
  assert.deepEqual(npmCalls(fx).filter((c) => c[0] === 'publish'), []);
});

withFixture('cli: --publish-dir checks each version, then publishes in order with a pinned registry and no scripts', {}, (fx) => {
  const { dir, plan } = packed(fx);
  const r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true' });
  assert.equal(r.status, 0, r.out);
  const calls = npmCalls(fx);
  const views = calls.filter((c) => c[0] === 'view');
  assert.deepEqual(views.map((c) => c[1]), plan.map((p) => `${p.name}@${p.version}`));
  for (const c of views) assert.ok(c.includes(REGISTRY) && c.includes('--ignore-scripts') && !c.includes('--prefer-online'), c.join(' '));
  const pubs = calls.filter((c) => c[0] === 'publish');
  assert.deepEqual(pubs.map((c) => c[1]), plan.map((p) => join(dir, p.file)));
  for (const c of pubs) assert.deepEqual(c.slice(2), ['--provenance', '--access', 'public', '--tag', 'latest', REGISTRY, '--@mik3dev:registry=https://registry.npmjs.org/', '--ignore-scripts']);
});

withFixture('cli: a stable version is planned, packed and published to latest', { pre: null, version: '1.0.0' }, (fx) => {
  const dry = run(fx, ['--dry-run']);
  assert.equal(dry.status, 0, dry.out);
  assert.equal(dry.out.match(/would publish @mik3dev\/[a-z-]+@1\.0\.0 --tag latest/g).length, 4);
  const { dir, plan } = packed(fx);
  assert.deepEqual([...new Set(plan.map((p) => p.version))], ['1.0.0']);
  const r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true' });
  assert.equal(r.status, 0, r.out);
  const pubs = npmCalls(fx).filter((c) => c[0] === 'publish');
  assert.deepEqual(pubs.map((c) => c[1]), plan.map((p) => join(dir, p.file)));
  for (const c of pubs) assert.equal(c[c.indexOf('--tag') + 1], 'latest');
});

withFixture('cli: a pre.json holding null is not a missing file', { pre: 'null', version: '1.0.0' }, (fx) => {
  const r = run(fx, ['--dry-run']);
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /merge the Version Packages PR/);
});

withFixture('cli: --publish-dir skips a version on npm with the same bytes and fails on other bytes', {}, (fx) => {
  const { dir, plan } = packed(fx);
  const spec = `${plan[0].name}@${plan[0].version}`;
  const same = { [`${spec} version`]: VERSION, [`${spec} dist.integrity`]: sri(join(dir, plan[0].file)) };
  let r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true', NPM_STUB_VIEW: JSON.stringify(same) });
  assert.equal(r.status, 0, r.out);
  assert.equal(npmCalls(fx).filter((c) => c[0] === 'publish').length, 3);
  rmSync(fx.log);
  const other = { ...same, [`${spec} dist.integrity`]: 'sha512-AAAA' };
  r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true', NPM_STUB_VIEW: JSON.stringify(other) });
  assert.equal(r.status, 1);
  assert.match(r.out, /different contents/);
  assert.equal(npmCalls(fx).filter((c) => c[0] === 'publish').length, 0);
});

withFixture('cli: --publish-dir rechecks with --prefer-online after a publish error', {}, (fx) => {
  const { dir, plan } = packed(fx);
  const spec = `${plan[1].name}@${plan[1].version}`;
  const view = { [`${spec} version fresh`]: VERSION, [`${spec} dist.integrity fresh`]: sri(join(dir, plan[1].file)) };
  const r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true', NPM_STUB_VIEW: JSON.stringify(view), NPM_STUB_FAIL: plan[1].file });
  assert.equal(r.status, 0, r.out);
  const fresh = npmCalls(fx).filter((c) => c[0] === 'view' && c.includes('--prefer-online'));
  assert.deepEqual(fresh.map((c) => [c[1], c[2]]), [[spec, 'version'], [spec, 'dist.integrity']]);
  assert.equal(npmCalls(fx).filter((c) => c[0] === 'publish').length, 4);
});

withFixture('cli: --publish-dir refuses npm older than 11.5.1', {}, (fx) => {
  const { dir } = packed(fx);
  const r = run(fx, ['--publish-dir', dir], { GITHUB_ACTIONS: 'true', NPM_STUB_VERSION: '11.5.0' });
  assert.equal(r.status, 1);
  assert.match(r.out, /npm >= 11\.5\.1/);
});
