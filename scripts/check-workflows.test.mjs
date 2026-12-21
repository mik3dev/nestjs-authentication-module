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

test('checkReleasePr accepts [[ ]] and { } inside a run block', () => {
  const run = `\n      - run: |\n          if [[ -n "\${X}" ]]; then echo { a }; fi\n      - run: echo [x] {y}`;
  assert.deepEqual(checkReleasePr(base.replace('    steps:', `    steps:${run}`)), []);
});

bad('uses value folded onto the next line', base.replace(`      - uses: actions/checkout@${SHA} # v7.0.1`, '      - uses:\n          actions/checkout@v4'));
bad('uses value as a block scalar', base.replace(`      - uses: actions/checkout@${SHA} # v7.0.1`, '      - uses: >-\n          actions/checkout@v4'));

// --- publish.yml ---

const publishYml = ({
  on = 'on:\n  workflow_dispatch:',
  gateIf = "    if: github.ref == 'refs/heads/main'",
  pubIf = "    if: github.ref == 'refs/heads/main'",
  env = '    environment: npm-publish',
  gatePerms = '      contents: read',
  pubPerms = '      contents: read\n      id-token: write',
  tagPerms = '      contents: write',
  pubRun = '      - run: pnpm release',
  gateExtra = '',
  tagExtra = '',
} = {}) => `name: Publish

${on}

permissions:
  contents: read

concurrency:
  group: publish
  cancel-in-progress: false

jobs:
  gate:
${gateIf}
    runs-on: ubuntu-latest
    permissions:
${gatePerms}
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
        with:
          persist-credentials: false
      - run: node scripts/publish.mjs --dry-run
      - run: pnpm test${gateExtra}

  publish:
    needs: gate
${pubIf}
    runs-on: ubuntu-latest
${env}
    permissions:
${pubPerms}
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
        with:
          persist-credentials: false
${pubRun}

  tag:
    needs: publish
    runs-on: ubuntu-latest
    permissions:
${tagPerms}
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
        with:
          persist-credentials: false
      - run: |
          if [[ -n "\${version}" ]]; then echo "{ok}"; fi
        env:
          GH_TOKEN: \${{ github.token }}${tagExtra}
`;

test('checkPublish accepts a valid workflow', () => {
  assert.deepEqual(checkPublish(publishYml()), []);
});

const badPub = (name, text) => test(`checkPublish rejects ${name}`, () => assert.ok(checkPublish(text).length > 0, name));

badPub('a push trigger', publishYml({ on: 'on:\n  push:\n    branches:\n      - main' }));
badPub('a push trigger next to workflow_dispatch', publishYml({ on: 'on:\n  workflow_dispatch:\n  push:' }));
badPub('a schedule trigger', publishYml({ on: 'on:\n  schedule:\n    - cron: "0 0 * * *"' }));
badPub('a workflow_run trigger', publishYml({ on: 'on:\n  workflow_run:' }));
badPub('a flow-style trigger', publishYml({ on: 'on: [workflow_dispatch, push]' }));
badPub('a duplicate on key', publishYml({ on: 'on:\n  workflow_dispatch:\n\n"on":\n  push:' }));
badPub('no environment on the publish job', publishYml({ env: '' }));
badPub('another environment on the publish job', publishYml({ env: '    environment: prod' }));
badPub('id-token on the gate job', publishYml({ gatePerms: '      contents: read\n      id-token: write' }));
badPub('id-token on the tag job', publishYml({ tagPerms: '      contents: write\n      id-token: write' }));
badPub('id-token at top level', publishYml().replace('permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  id-token: write\n'));
badPub('quoted id-token key on the gate job', publishYml({ gatePerms: '      contents: read\n      "id-token": write' }));
badPub('contents: write on the publish job', publishYml({ pubPerms: '      contents: write\n      id-token: write' }));
badPub('an extra permission on the publish job', publishYml({ pubPerms: '      contents: read\n      id-token: write\n      packages: write' }));
badPub('no id-token on the publish job', publishYml({ pubPerms: '      contents: read' }));
badPub('contents: write on the gate job', publishYml({ gatePerms: '      contents: write' }));
badPub('pull-requests on the tag job', publishYml({ tagPerms: '      contents: write\n      pull-requests: write' }));
badPub('write-all', publishYml({ pubPerms: '' }).replace('    permissions:\n\n    steps:', '    permissions: write-all\n    steps:'));
badPub('flow-style permissions', publishYml().replace('    permissions:\n      contents: read\n      id-token: write', '    permissions: { contents: read, id-token: write }'));
for (const tok of ['NPM_TOKEN: x', 'NODE_AUTH_TOKEN: x', '//registry.npmjs.org/:_authToken=x', 'X: ${{ secrets.NPM }}', 'secrets: inherit']) {
  badPub(`credential ${tok}`, publishYml({ tagExtra: `\n          ${tok}` }));
}
badPub('an unpinned uses', publishYml().replace(`      - uses: actions/checkout@${SHA} # v7.0.1\n        with:\n          persist-credentials: false\n${'      - run: node'}`, '      - uses: actions/checkout@v7\n      - run: node'));
badPub('a folded uses', publishYml({ tagExtra: '\n      - uses:\n          actions/setup-node@v4' }));
badPub('no main guard on the publish job', publishYml({ pubIf: '' }));
badPub('another guard on the publish job', publishYml({ pubIf: "    if: github.ref_name != ''" }));
badPub('no main guard on the gate job', publishYml({ gateIf: '' }));
badPub('the release command outside the publish job', publishYml({ gateExtra: '\n      - run: pnpm release' }));
badPub('a publish command in the tag job', publishYml({ tagExtra: '\n      - run: npm publish x.tgz' }));
badPub('publish.mjs without --dry-run in the gate job', publishYml({ gateExtra: '\n      - run: node scripts/publish.mjs' }));
badPub('no release command in the publish job', publishYml({ pubRun: '      - run: echo hi' }));
badPub('an extra job', publishYml({ tagExtra: '\n\n  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo' }));
badPub('a missing needs on the publish job', publishYml().replace('    needs: gate\n', ''));
badPub('a missing needs on the tag job', publishYml().replace('    needs: publish\n', ''));
badPub('a flow-style step', publishYml({ gateExtra: '\n      - { run: echo }' }));
