import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { findWorkspaceRanges } from './check-pack.mjs';

test('flags a workspace: dependency and ignores real ranges', () => {
  assert.deepEqual(
    findWorkspaceRanges({
      dependencies: { a: 'workspace:^' },
      peerDependencies: { b: '^1.0.0' },
    }),
    ['a'],
  );
});

test('flags a workspace: optionalDependency', () => {
  assert.deepEqual(findWorkspaceRanges({ optionalDependencies: { c: 'workspace:*' } }), ['c']);
});

test('empty manifest has none', () => {
  assert.deepEqual(findWorkspaceRanges({}), []);
});

test('flags a workspace: peerDependency', () => {
  assert.deepEqual(findWorkspaceRanges({ peerDependencies: { d: 'workspace:^' } }), ['d']);
});

test('CLI on a missing dir prints one constant line, exit 1, no stack', () => {
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('./check-pack.mjs', import.meta.url)), '/nonexistent-check-pack-dir'], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.equal(r.stderr.trim(), 'check-pack: could not pack /nonexistent-check-pack-dir');
  assert.equal(r.stdout, '');
});
