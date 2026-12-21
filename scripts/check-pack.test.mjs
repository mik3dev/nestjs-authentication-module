import { test } from 'node:test';
import assert from 'node:assert/strict';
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
