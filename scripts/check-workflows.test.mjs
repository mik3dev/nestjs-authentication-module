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
