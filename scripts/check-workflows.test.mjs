import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkPublish, checkReleasePr } from './check-workflows.mjs';

const SHA = '0123456789abcdef0123456789abcdef01234567';

const releasePr = ({ on, perms = '', uses = `changesets/action@${SHA} # v2.1.2`, extra = '' } = {}) => `name: Release PR

${on ?? 'on:\n  push:\n    branches: [main]'}

permissions:
  contents: read

jobs:
  version:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write${perms}
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
      - uses: ${uses}
        with:
          version: pnpm version-packages${extra}
`;

test('checkReleasePr accepts a valid workflow', () => {
  assert.deepEqual(checkReleasePr(releasePr()), []);
});

test('checkReleasePr rejects an id-token permission', () => {
  assert.ok(checkReleasePr(releasePr({ perms: '\n      id-token: write' })).length > 0);
  assert.ok(checkReleasePr(releasePr({ perms: '\n      id-token: none' })).length > 0);
});

test('checkReleasePr rejects a publish input', () => {
  assert.ok(checkReleasePr(releasePr({ extra: '\n          publish: pnpm release' })).length > 0);
});

test('checkReleasePr rejects publish commands', () => {
  for (const cmd of ['npm publish', 'pnpm publish', 'changeset publish']) {
    const v = checkReleasePr(releasePr({ extra: `\n          x: ${cmd}` }));
    assert.ok(v.length > 0, cmd);
  }
});

test('checkReleasePr rejects unpinned actions', () => {
  assert.ok(checkReleasePr(releasePr({ uses: 'changesets/action@v2' })).length > 0);
  assert.ok(checkReleasePr(releasePr({ uses: 'changesets/action@main' })).length > 0);
});

test('checkReleasePr rejects other triggers', () => {
  assert.ok(checkReleasePr(releasePr({ on: 'on:\n  pull_request:' })).length > 0);
  assert.ok(checkReleasePr(releasePr({ on: 'on:\n  push:\n    branches: [main]\n  workflow_dispatch:' })).length > 0);
  assert.ok(checkReleasePr(releasePr({ on: 'on:\n  push:\n    branches: [dev]' })).length > 0);
  assert.ok(checkReleasePr(releasePr({ on: 'on:\n  push:\n    tags: [v*]' })).length > 0);
  assert.ok(checkReleasePr(releasePr({ on: 'on:\n  schedule:\n    - cron: "0 0 * * *"' })).length > 0);
});

test('checkReleasePr ignores commented lines', () => {
  assert.deepEqual(checkReleasePr(releasePr({ extra: '\n          # publish: pnpm release' })), []);
});

test('checkPublish flags unpinned actions only (stub)', () => {
  assert.deepEqual(checkPublish(`jobs:\n  p:\n    steps:\n      - uses: actions/checkout@${SHA} # v7\n`), []);
  assert.ok(checkPublish('jobs:\n  p:\n    steps:\n      - uses: actions/checkout@v7\n').length > 0);
});

const bad = (name, text) => test(`checkReleasePr rejects ${name}`, () => assert.ok(checkReleasePr(text).length > 0, name));
const base = releasePr();

bad('flow-style job permissions with id-token', base.replace(/    permissions:\n      contents: write\n      pull-requests: write/, '    permissions: { contents: write, pull-requests: write, id-token: write }'));
bad('flow-style top-level permissions with id-token', base.replace('permissions:\n  contents: read', 'permissions: { contents: read, id-token: write }'));
bad('quoted id-token key', releasePr({ perms: '\n      "id-token": write' }));
bad('flow-style with publish', base.replace('with:\n          version: pnpm version-packages', 'with: { version: pnpm version-packages, publish: pnpm release }'));
bad('quoted publish key', releasePr({ extra: '\n          "publish": pnpm release' }));
bad('write-all permissions', base.replace('permissions:\n  contents: read', 'permissions: write-all'));
bad('read-all permissions', base.replace('permissions:\n  contents: read', 'permissions: read-all'));
for (const cmd of ['pnpm -r publish', 'pnpm --filter x publish', 'pnpm release', 'pnpm run release', 'changeset publish', 'yarn npm publish', 'yarn publish']) {
  bad(`command ${cmd}`, releasePr({ extra: `\n          x: ${cmd}` }));
}
for (const tok of ['NPM_TOKEN: x', 'NODE_AUTH_TOKEN: x', '_authToken=x', 'X: ${{ secrets.OTHER }}', 'secrets: inherit']) {
  bad(`credential ${tok}`, releasePr({ extra: `\n          y: ${tok}` }));
}
bad('flow-style uses', base.replace(`      - uses: actions/checkout@${SHA} # v7.0.1`, '      - { uses: actions/checkout@v4 }'));
bad('extra job permission', releasePr({ perms: '\n      actions: write' }));
bad('extra top-level permission', base.replace('permissions:\n  contents: read', 'permissions:\n  contents: read\n  actions: read'));
bad('missing top-level permissions', base.replace('permissions:\n  contents: read\n', ''));
bad('missing job permission', base.replace('      pull-requests: write', ''));
bad('duplicate on key', base.replace('permissions:\n  contents: read', 'on:\n  push:\n    branches: [main]\n\npermissions:\n  contents: read'));

test('checkPublish rejects flow-style uses', () => {
  assert.ok(checkPublish('steps:\n  - { uses: actions/checkout@v4 }\n').length > 0);
});
