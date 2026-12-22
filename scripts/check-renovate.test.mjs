import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const path = join(dirname(fileURLToPath(import.meta.url)), '..', 'renovate.json');
const config = JSON.parse(readFileSync(path, 'utf8'));
const rules = config.packageRules ?? [];

/** Every object in the config (root and nested), to scan for forbidden keys. */
function* walk(node) {
  if (Array.isArray(node)) for (const n of node) yield* walk(n);
  else if (node && typeof node === 'object') {
    yield node;
    for (const v of Object.values(node)) yield* walk(v);
  }
}

test('renovate.json uses the recommended preset and the schema', () => {
  assert.deepEqual(config.extends, ['config:recommended']);
  assert.match(config.$schema, /^https:\/\/docs\.renovatebot\.com\/renovate-schema\.json$/);
});

test('renovate.json holds every update back for 7 days, strictly', () => {
  assert.equal(config.minimumReleaseAge, '7 days');
  assert.equal(config.internalChecksFilter, 'strict');
});

test('renovate.json never automerges', () => {
  for (const node of walk(config)) {
    for (const key of ['automerge', 'automergeType', 'platformAutomerge', 'ignoreTests']) {
      assert.ok(!(key in node) || node[key] === false, `${key} must be absent or false`);
    }
  }
});

test('renovate.json pins github-actions digests', () => {
  const rule = rules.find((r) => r.matchManagers?.includes('github-actions'));
  assert.ok(rule, 'github-actions rule');
  assert.equal(rule.pinDigests, true);
});

test('renovate.json leaves peerDependencies ranges alone', () => {
  const rule = rules.find((r) => r.matchDepTypes?.includes('peerDependencies'));
  assert.ok(rule, 'peerDependencies rule');
  assert.equal(rule.enabled, false);
});

test('renovate.json groups non-major devDependencies', () => {
  const rule = rules.find((r) => r.matchDepTypes?.includes('devDependencies'));
  assert.ok(rule, 'devDependencies rule');
  assert.deepEqual(rule.matchUpdateTypes, ['patch', 'minor']);
  assert.ok(rule.groupName);
});

test('renovate.json disables lockFileMaintenance', () => {
  assert.equal(config.lockFileMaintenance?.enabled, false);
});

test('renovate.json keeps the Node runtime floors out of updates', () => {
  const byName = rules.find((r) => r.matchDepNames?.includes('node'));
  assert.ok(byName, 'matchDepNames node rule (setup-node, engines, .nvmrc)');
  assert.equal(byName.enabled, false);
  const byType = rules.find((r) => r.matchDepTypes?.includes('engines'));
  assert.ok(byType, 'engines rule');
  assert.equal(byType.enabled, false);
  const nvm = rules.find((r) => r.matchManagers?.includes('nvm'));
  assert.ok(nvm, 'nvm rule');
  assert.equal(nvm.enabled, false);
});

test('renovate.json lockFileMaintenance has no schedule', () => {
  assert.deepEqual(Object.keys(config.lockFileMaintenance), ['enabled']);
});

test('renovate.json devDependencies group never includes major', () => {
  const rule = rules.find((r) => r.matchDepTypes?.includes('devDependencies'));
  assert.ok(Array.isArray(rule.matchUpdateTypes));
  assert.ok(!rule.matchUpdateTypes.includes('major'));
});

test('renovate.json keeps @types/node on the Node 24 major (no types for runtimes we do not run)', () => {
  const rule = rules.find((r) => r.matchPackageNames?.includes('@types/node'));
  assert.ok(rule, '@types/node rule');
  assert.equal(rule.allowedVersions, '<25');
});

test('renovate.json holds TypeScript below 7 (decorator metadata, swc and TypeDoc need a deliberate upgrade)', () => {
  const rule = rules.find((r) => r.matchPackageNames?.includes('typescript'));
  assert.ok(rule, 'typescript rule');
  assert.equal(rule.allowedVersions, '<7');
});

test('renovate.json opens no Dependency Dashboard issue (it shows on the npm package page)', () => {
  assert.equal(config.dependencyDashboard, false);
});

test('renovate.json disables docker majors (postgres in examples and CI), bumped by hand', () => {
  const rule = rules.find((r) => r.matchDatasources?.includes('docker'));
  assert.ok(rule, 'docker rule');
  assert.deepEqual(rule.matchUpdateTypes, ['major']);
  assert.equal(rule.enabled, false);
});
