import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkBaseline, checkCodeql, checkDocs, checkPublish, checkReleasePr } from './check-workflows.mjs';
import { checkoutsWithoutCredentials } from './workflow-yaml.mjs';

const SHA = '0123456789abcdef0123456789abcdef01234567';

const CO = (indent = '      ') => `${indent}- uses: actions/checkout@${SHA} # v7.0.1\n${indent}  with:\n${indent}    persist-credentials: false`;

const RP_NODE = `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          package-manager-cache: false`;
const RP_INPUTS =
  '          version-script: pnpm version-packages\n          pr-title: "chore(release): version packages"\n          commit-message: "chore(release): version packages"';

const releasePr = ({ on, perms = '', uses = `changesets/action@${SHA} # v2.1.2`, extra = '', node = RP_NODE, checkout = CO(), inputs = RP_INPUTS } = {}) => `name: Release PR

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
${checkout}
      - uses: pnpm/action-setup@${SHA} # v6.1.1
${node}
      - run: pnpm install --frozen-lockfile
      - uses: ${uses}
        with:
${inputs}${extra}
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

bad('flow-style job permissions with id-token', base.replace(/ {4}permissions:\n {6}contents: write\n {6}pull-requests: write/, '    permissions: { contents: write, pull-requests: write, id-token: write }'));
bad('flow-style top-level permissions with id-token', base.replace('permissions:\n  contents: read', 'permissions: { contents: read, id-token: write }'));
bad('quoted id-token key', releasePr({ perms: '\n      "id-token": write' }));
bad('flow-style with publish', base.replace(`with:\n${RP_INPUTS}`, 'with: { version-script: pnpm version-packages, publish-script: pnpm release }'));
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

test('checkReleasePr accepts [[ ]] and { } inside a run block (no flow-style violation)', () => {
  const run = `\n      - run: |\n          if [[ -n "\${X}" ]]; then echo { a }; fi\n      - run: echo [x] {y}`;
  assert.deepEqual(checkReleasePr(base.replace('    steps:', `    steps:${run}`)).filter((v) => /flow-style/.test(v)), []);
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
  gateCheckout = CO(),
  pubCheckout = CO(),
  pubRun = '      - run: node scripts/publish.mjs --publish-dir "$RUNNER_TEMP/release"',
  pubNode = `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          package-manager-cache: false`,
  gateExtra = '',
  pubExtra = '',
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
${gateCheckout}
      - run: pnpm install --frozen-lockfile
      - run: node scripts/publish.mjs --dry-run
      - run: pnpm test
      - run: node scripts/check-workflows.mjs
      - run: node scripts/check-docs-hygiene.mjs${gateExtra}
      - run: node scripts/publish.mjs --pack-only "$RUNNER_TEMP/release"
      - uses: actions/upload-artifact@${SHA} # v7.0.2
        with:
          name: release-tarballs
          path: \${{ runner.temp }}/release

  publish:
    needs: gate
${pubIf}
    runs-on: ubuntu-latest
${env}
    permissions:
${pubPerms}
    steps:
${pubCheckout}
${pubNode}
      - uses: actions/download-artifact@${SHA} # v8.0.2
        with:
          name: release-tarballs
          path: \${{ runner.temp }}/release
      - run: npm --version${pubExtra}
${pubRun}

  tag:
    needs: publish
    runs-on: ubuntu-latest
    permissions:
${tagPerms}
    steps:
${CO()}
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
badPub('an environment mapping', publishYml({ env: '    environment:\n      name: npm-publish' }));
badPub('id-token on the gate job', publishYml({ gatePerms: '      contents: read\n      id-token: write' }));
badPub('id-token on the tag job', publishYml({ tagPerms: '      contents: write\n      id-token: write' }));
badPub('id-token at top level', publishYml().replace('permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  id-token: write\n'));
badPub('quoted id-token key on the gate job', publishYml({ gatePerms: '      contents: read\n      "id-token": write' }));
badPub('contents: write on the publish job', publishYml({ pubPerms: '      contents: write\n      id-token: write' }));
badPub('an extra permission on the publish job', publishYml({ pubPerms: '      contents: read\n      id-token: write\n      packages: write' }));
badPub('no id-token on the publish job', publishYml({ pubPerms: '      contents: read' }));
badPub('contents: write on the gate job', publishYml({ gatePerms: '      contents: write' }));
badPub('pull-requests on the tag job', publishYml({ tagPerms: '      contents: write\n      pull-requests: write' }));
badPub('write-all', publishYml().replace('    permissions:\n      contents: read\n      id-token: write', '    permissions: write-all'));
badPub('flow-style permissions', publishYml().replace('    permissions:\n      contents: read\n      id-token: write', '    permissions: { contents: read, id-token: write }'));
badPub('an anchored permissions block', publishYml().replace('    permissions:\n      contents: read\n    steps:', '    permissions: &p\n      contents: read\n    steps:'));
for (const tok of ['NPM_TOKEN: x', 'NODE_AUTH_TOKEN: x', '//registry.npmjs.org/:_authToken=x', 'X: ${{ secrets.NPM }}', 'secrets: inherit']) {
  badPub(`credential ${tok}`, publishYml({ tagExtra: `\n          ${tok}` }));
}
badPub('an unpinned checkout', publishYml({ gateCheckout: '      - uses: actions/checkout@v7\n        with:\n          persist-credentials: false' }));
badPub('an unpinned download-artifact', publishYml().replace(`actions/download-artifact@${SHA}`, 'actions/download-artifact@v8'));
badPub('an unpinned upload-artifact', publishYml().replace(`actions/upload-artifact@${SHA}`, 'actions/upload-artifact@v7'));
badPub('no upload-artifact in the gate job', publishYml().replace(`actions/upload-artifact@${SHA}`, `actions/cache@${SHA}`));
badPub('no download-artifact in the publish job', publishYml().replace(`actions/download-artifact@${SHA}`, `actions/cache@${SHA}`));
badPub('a folded uses', publishYml({ tagExtra: '\n      - uses:\n          actions/setup-node@v4' }));
badPub('no main guard on the publish job', publishYml({ pubIf: '' }));
badPub('another guard on the publish job', publishYml({ pubIf: "    if: github.ref_name != ''" }));
badPub('no main guard on the gate job', publishYml({ gateIf: '' }));
badPub('the release command in the gate job', publishYml({ gateExtra: '\n      - run: pnpm release' }));
badPub('--publish-dir in the gate job', publishYml({ gateExtra: '\n      - run: node scripts/publish.mjs --publish-dir x' }));
badPub('publish.mjs without a safe flag in the gate job', publishYml({ gateExtra: '\n      - run: node scripts/publish.mjs' }));
badPub('a ./ path variant in the gate job', publishYml({ gateExtra: '\n      - run: node ./scripts/publish.mjs --publish-dir x' }));
badPub('a scripts/./ path variant in the gate job', publishYml({ gateExtra: '\n      - run: node scripts/./publish.mjs' }));
badPub('a publish command in the tag job', publishYml({ tagExtra: '\n      - run: npm publish x.tgz' }));
badPub('publish.mjs in the tag job', publishYml({ tagExtra: '\n      - run: node scripts/publish.mjs --dry-run' }));
badPub('a direct npm publish in the publish job', publishYml({ pubExtra: '\n      - run: npm publish x.tgz' }));
badPub('no publish-dir run in the publish job', publishYml({ pubRun: '      - run: echo hi' }));
badPub('pnpm install in the publish job', publishYml({ pubExtra: '\n      - run: pnpm install --frozen-lockfile' }));
badPub('npm ci in the publish job', publishYml({ pubExtra: '\n      - run: npm ci' }));
badPub('npm install in the publish job', publishYml({ pubExtra: '\n      - run: npm install -g npm@11' }));
badPub('a build in the publish job', publishYml({ pubExtra: '\n      - run: pnpm build' }));
badPub('pnpm/action-setup in the publish job', publishYml({ pubExtra: `\n      - uses: pnpm/action-setup@${SHA} # v6.1.1` }));
badPub('a cache input in the publish job', publishYml({ pubNode: `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          package-manager-cache: false\n          cache: pnpm` }));
badPub('package-manager-cache: true in the publish job', publishYml({ pubNode: `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          package-manager-cache: true` }));
badPub('no package-manager-cache in the publish job', publishYml({ pubNode: `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24` }));
badPub('registry-url on setup-node in the publish job', publishYml({ pubNode: `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          package-manager-cache: false\n          registry-url: https://registry.npmjs.org` }));
badPub('a third-party uses in the publish job', publishYml({ pubExtra: `\n      - uses: someone/action@${SHA} # v1` }));
badPub('a local uses in the publish job', publishYml({ pubExtra: '\n      - uses: ./.github/actions/x' }));
badPub('job-level env in the publish job', publishYml({ env: '    environment: npm-publish\n    env:\n      NODE_OPTIONS: --require ./x.js' }));
badPub('step env NODE_OPTIONS in the publish job', publishYml({ pubRun: '      - run: node scripts/publish.mjs --publish-dir "$RUNNER_TEMP/release"\n        env:\n          NODE_OPTIONS: --require ./x.js' }));
badPub('step env npm_config_registry in the publish job', publishYml({ pubExtra: '\n        env:\n          npm_config_registry: https://evil.example' }));
badPub('node -e in the publish job', publishYml({ pubExtra: '\n      - run: node -e "1"' }));
badPub('a block-scalar run in the publish job', publishYml({ pubExtra: '\n      - run: |\n          echo hi' }));
badPub('run-id on download-artifact', publishYml().replace('          name: release-tarballs\n          path: ${{ runner.temp }}/release\n      - run: npm', '          name: release-tarballs\n          path: ${{ runner.temp }}/release\n          run-id: 1\n      - run: npm'));
badPub('github-token on download-artifact', publishYml().replace('          name: release-tarballs\n          path: ${{ runner.temp }}/release\n      - run: npm', '          name: release-tarballs\n          path: ${{ runner.temp }}/release\n          github-token: ${{ github.token }}\n      - run: npm'));
badPub('an extra checkout input in the publish job', publishYml({ pubCheckout: `      - uses: actions/checkout@${SHA} # v7.0.1\n        with:\n          persist-credentials: false\n          ref: other` }));
badPub('a step-level if in the publish job', publishYml({ pubExtra: "\n        if: always()" }));
badPub('a working-directory in the publish job', publishYml({ pubExtra: '\n        working-directory: x' }));
badPub('a services block in the publish job', publishYml({ env: '    environment: npm-publish\n    services:\n      x:\n        image: y' }));
badPub('checkout without persist-credentials: false in the gate job', publishYml({ gateCheckout: `      - uses: actions/checkout@${SHA} # v7.0.1` }));
badPub('checkout with persist-credentials: true in the publish job', publishYml({ pubCheckout: `      - uses: actions/checkout@${SHA} # v7.0.1\n        with:\n          persist-credentials: true` }));
badPub('an extra job', publishYml({ tagExtra: '\n\n  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo' }));
badPub('a job header with a trailing comment', publishYml({ tagExtra: '\n\n  evil: # x\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - run: npm publish x.tgz' }));
badPub('an unrecognised line under jobs', publishYml({ tagExtra: '\n\n  "ev il":\n    runs-on: ubuntu-latest' }));
badPub('a missing needs on the publish job', publishYml().replace('    needs: gate\n', ''));
badPub('a missing needs on the tag job', publishYml().replace('    needs: publish\n', ''));
badPub('a flow-style step', publishYml({ gateExtra: '\n      - { run: echo }' }));

test('checkPublish: the hidden-job probe (publish perms moved into a commented header) is rejected', () => {
  const text = publishYml({ pubPerms: '' })
    .replace('    permissions:\n\n    steps:', '    steps:')
    .replace('\n\n  tag:', '\n\n  evil: # x\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - run: npm publish x.tgz\n\n  tag:');
  assert.ok(checkPublish(text).some((v) => /jobs|unrecognised|publish job/.test(v)));
});

// --- top-level allowlist, runner, duplicate steps, publish-dir paths ---

for (const [name, block] of [
  ['workflow-level env', 'env:\n  NODE_OPTIONS: --require ./x.js'],
  ['workflow-level defaults', 'defaults:\n  run:\n    working-directory: x'],
  ['workflow-level defaults shell', 'defaults:\n  run:\n    shell: bash -e {0}'],
  ['an unknown top-level key', 'run-name: x'],
]) {
  badPub(name, publishYml().replace('\njobs:\n', `\n${block}\n\njobs:\n`));
  bad(name, base.replace('\njobs:\n', `\n${block}\n\njobs:\n`));
}
badPub('a self-hosted publish runner', publishYml().replace(/( {2}publish:\n(?: {4}.*\n)*?) {4}runs-on: ubuntu-latest/, '$1    runs-on: self-hosted'));
badPub('another publish runner', publishYml().replace(/( {2}publish:\n(?: {4}.*\n)*?) {4}runs-on: ubuntu-latest/, '$1    runs-on: ubuntu-22.04'));
badPub('a duplicate steps key in the publish job', publishYml({ pubRun: '      - run: node scripts/publish.mjs --publish-dir "$RUNNER_TEMP/release"\n    steps:\n      - run: echo' }));
for (const dir of ['/tmp/release', '../release', 'a/../../b', '"$RUNNER_TEMP/../x"', '"${RUNNER_TEMP}/a/../.."']) {
  badPub(`--publish-dir ${dir}`, publishYml({ pubRun: `      - run: node scripts/publish.mjs --publish-dir ${dir}` }));
}
badPub('a download path with ..', publishYml().replace('          path: ${{ runner.temp }}/release\n      - run: npm', '          path: ${{ runner.temp }}/../x\n      - run: npm'));

// --- docs.yml ---

const DEPLOY_IF = "    if: github.event_name == 'push' && github.ref == 'refs/heads/main'";

const docsYml = ({
  on = 'on:\n  pull_request:\n  push:\n    branches: [main]',
  buildPerms = '      contents: read',
  deployPerms = '      pages: write\n      id-token: write',
  deployIf = DEPLOY_IF,
  env = '    environment: github-pages',
  needs = '    needs: build',
  buildSteps = '',
  deploySteps = '',
  top = 'permissions:\n  contents: read',
} = {}) => `name: Docs

${on}

${top}

concurrency:
  group: docs-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
${buildPerms}
    steps:
${CO()}
      - uses: pnpm/action-setup@${SHA} # v6.1.1
      - uses: actions/setup-node@${SHA} # v7.2.0
        with:
          node-version: 24
          cache: pnpm
      - run: pnpm install --frozen-lockfile
      - run: pnpm run docs
      - uses: actions/upload-pages-artifact@${SHA} # v5.0.0
        if: github.event_name == 'push'
        with:
          path: docs-site${buildSteps}
  deploy:
${needs}
${deployIf}
    runs-on: ubuntu-latest
${env}
    permissions:
${deployPerms}
    steps:
      - uses: actions/deploy-pages@${SHA} # v5.0.1${deploySteps}
`;

test('checkDocs accepts a valid workflow', () => {
  assert.deepEqual(checkDocs(docsYml()), []);
});

test('checkDocs ignores commented lines', () => {
  assert.deepEqual(checkDocs(docsYml({ buildSteps: '\n      # - run: npm publish' })), []);
});

const badDocs = (name, text) => test(`checkDocs rejects ${name}`, () => assert.ok(checkDocs(text).length > 0, name));

badDocs('a missing deploy if', docsYml({ deployIf: '' }));
badDocs('a deploy if without the main ref', docsYml({ deployIf: "    if: github.event_name == 'push'" }));
badDocs('a deploy if on another ref', docsYml({ deployIf: "    if: github.event_name == 'push' && github.ref == 'refs/heads/dev'" }));
badDocs('a deploy if that also allows pull requests', docsYml({ deployIf: "    if: github.event_name == 'push' || github.event_name == 'pull_request'" }));
badDocs('a failure() deploy if', docsYml({ deployIf: '    if: always()' }));
badDocs('a duplicate deploy if', docsYml({ deployIf: `${DEPLOY_IF}\n    if: always()` }));
badDocs('a missing environment', docsYml({ env: '' }));
badDocs('another environment', docsYml({ env: '    environment: prod' }));
badDocs('an environment mapping', docsYml({ env: '    environment:\n      name: github-pages' }));
badDocs('a missing needs', docsYml({ needs: '' }));
badDocs('needs another job', docsYml({ needs: '    needs: deploy' }));
badDocs('pages: write on the build job', docsYml({ buildPerms: '      contents: read\n      pages: write' }));
badDocs('id-token on the build job', docsYml({ buildPerms: '      contents: read\n      id-token: write' }));
badDocs('quoted id-token on the build job', docsYml({ buildPerms: '      contents: read\n      "id-token": write' }));
badDocs('contents: write on the build job', docsYml({ buildPerms: '      contents: write' }));
badDocs('an extra permission on the build job', docsYml({ buildPerms: '      contents: read\n      actions: write' }));
badDocs('no permissions on the build job', docsYml({ buildPerms: '' }));
badDocs('pages: write at top level', docsYml({ top: 'permissions:\n  contents: read\n  pages: write' }));
badDocs('id-token at top level', docsYml({ top: 'permissions:\n  contents: read\n  id-token: write' }));
badDocs('a missing top-level permissions block', docsYml({ top: '' }));
badDocs('write-all permissions', docsYml({ top: 'permissions: write-all' }));
badDocs('read-all permissions', docsYml({ top: 'permissions: read-all' }));
badDocs('flow-style deploy permissions', docsYml({ deployPerms: '      pages: write\n      id-token: write' }).replace('    permissions:\n      pages: write\n      id-token: write', '    permissions: { pages: write, id-token: write }'));
badDocs('contents: read on the deploy job', docsYml({ deployPerms: '      pages: write\n      id-token: write\n      contents: read' }));
badDocs('no id-token on the deploy job', docsYml({ deployPerms: '      pages: write' }));
badDocs('no pages on the deploy job', docsYml({ deployPerms: '      id-token: write' }));
badDocs('contents: write on the deploy job', docsYml({ deployPerms: '      pages: write\n      id-token: write\n      contents: write' }));
badDocs('pages: write moved into a comment-headed job', docsYml().replace('  deploy:', '  # deploy:\n  other:\n    permissions:\n      pages: write\n  deploy:'));
badDocs('a pull_request_target trigger', docsYml({ on: 'on:\n  pull_request_target:\n  push:\n    branches: [main]' }));
badDocs('a workflow_dispatch trigger', docsYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  workflow_dispatch:' }));
badDocs('a push to another branch', docsYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [dev]' }));
badDocs('a push to a tag', docsYml({ on: 'on:\n  pull_request:\n  push:\n    tags: [v*]' }));
badDocs('a schedule trigger', docsYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n    - cron: "0 0 * * *"' }));
badDocs('a missing pull_request trigger', docsYml({ on: 'on:\n  push:\n    branches: [main]' }));
badDocs('a flow-style trigger', docsYml({ on: 'on: [pull_request, push]' }));
badDocs('a duplicate on key', docsYml().replace('concurrency:', '"on":\n  workflow_dispatch:\n\nconcurrency:'));
badDocs('an unpinned action', docsYml({ deploySteps: '' }).replace(`actions/deploy-pages@${SHA}`, 'actions/deploy-pages@v5'));
badDocs('an unpinned upload action', docsYml().replace(`actions/upload-pages-artifact@${SHA}`, 'actions/upload-pages-artifact@v5'));
badDocs('a flow-style uses', docsYml({ buildSteps: '\n      - { uses: actions/checkout@v4 }' }));
badDocs('a folded uses value', docsYml({ buildSteps: '\n      - uses:\n          actions/checkout@v4' }));
badDocs('a checkout without persist-credentials: false', docsYml().replace('        with:\n          persist-credentials: false', ''));
badDocs('a checkout with persist-credentials: true', docsYml().replace('persist-credentials: false', 'persist-credentials: true'));
for (const cmd of ['npm publish', 'pnpm publish', 'pnpm -r publish', 'changeset publish', 'pnpm release', 'pnpm run release', 'yarn npm publish']) {
  badDocs(`command ${cmd}`, docsYml({ buildSteps: `\n      - run: ${cmd}` }));
}
for (const tok of ['NPM_TOKEN: x', 'NODE_AUTH_TOKEN: x', '_authToken=x', 'X: ${{ secrets.OTHER }}', 'secrets: inherit']) {
  badDocs(`credential ${tok}`, docsYml({ buildSteps: `\n        env:\n          y: ${tok}` }));
}
badDocs('a run step in the deploy job', docsYml({ deploySteps: '\n      - run: echo hi' }));
badDocs('another action in the deploy job', docsYml({ deploySteps: `\n      - uses: actions/checkout@${SHA} # v7.0.1` }));
badDocs('a third job', docsYml() + `  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n`);
badDocs('a missing deploy job', docsYml().replace(/ {2}deploy:[\s\S]*$/, ''));
badDocs('a stray line under jobs', docsYml().replace('jobs:\n', 'jobs:\n junk: 1\n'));
badDocs('a workflow-level env', docsYml().replace('concurrency:', 'env:\n  X: 1\n\nconcurrency:'));
badDocs('a top-level defaults block', docsYml().replace('concurrency:', 'defaults:\n  run:\n    shell: bash\n\nconcurrency:'));

// step / job-key allowlists and runners
const dm = (a, b) => docsYml().replace(a, b);
badDocs('a build step with an extra run', dm('      - run: pnpm run docs', '      - run: pnpm run docs\n      - run: echo hi'));
badDocs('a build step replaced by another command', dm('pnpm run docs', 'pnpm run docs && curl x'));
badDocs('a build install without frozen-lockfile', dm('pnpm install --frozen-lockfile', 'pnpm install'));
badDocs('a build step with an env block', dm('      - run: pnpm run docs', '      - run: pnpm run docs\n        env:\n          X: 1'));
badDocs('a build step with shell', dm('      - run: pnpm run docs', '      - run: pnpm run docs\n        shell: bash'));
badDocs('a missing setup-node', dm(`      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          cache: pnpm\n`, ''));
badDocs('a setup-node with an extra input', dm('          cache: pnpm', '          cache: pnpm\n          registry-url: https://x'));
badDocs('a pnpm setup with inputs', dm(`pnpm/action-setup@${SHA} # v6.1.1`, `pnpm/action-setup@${SHA} # v6.1.1\n        with:\n          run_install: true`));
badDocs('an upload without an if', dm("        if: github.event_name == 'push'\n", ''));
badDocs('an upload with an always() if', dm("if: github.event_name == 'push'", 'if: always()'));
badDocs('an upload of another path', dm('path: docs-site', 'path: .'));
badDocs('an upload with an extra input', dm('path: docs-site', 'path: docs-site\n          name: x'));
badDocs('an upload before the docs build', dm('      - run: pnpm run docs\n', ''));
badDocs('a third-party action in the build job', docsYml({ buildSteps: `\n      - uses: other/action@${SHA} # v1` }));
badDocs('a deploy step with inputs', docsYml({ deploySteps: '\n        with:\n          token: x' }));
badDocs('a deploy step with an if', docsYml({ deploySteps: '\n        if: always()' }));
badDocs('a deploy step with an env block', docsYml({ deploySteps: '\n        env:\n          X: 1' }));
for (const job of ['build', 'deploy']) {
  const at = job === 'build' ? '  build:\n' : '  deploy:\n';
  badDocs(`a container on the ${job} job`, dm(at, `${at}    container: node:24\n`));
  badDocs(`services on the ${job} job`, dm(at, `${at}    services:\n      db:\n        image: x\n`));
  badDocs(`env on the ${job} job`, dm(at, `${at}    env:\n      X: 1\n`));
}
badDocs('a self-hosted build runner', dm('  build:\n    runs-on: ubuntu-latest', '  build:\n    runs-on: self-hosted'));
badDocs('a matrix build runner', dm('  build:\n    runs-on: ubuntu-latest', '  build:\n    runs-on: ${{ matrix.os }}'));
badDocs('a non-ubuntu-latest deploy runner', docsYml().replace('    runs-on: ubuntu-latest\n    environment', '    runs-on: ubuntu-22.04\n    environment'));
badDocs('a flow-style runs-on', dm('  build:\n    runs-on: ubuntu-latest', '  build:\n    runs-on: [ubuntu-latest]'));

const runnerCases = [
  ['a container', '    container: node:24\n'],
  ['services', '    services:\n      db:\n        image: x\n'],
  ['a self-hosted runner', null],
];
for (const [what, extra] of runnerCases) {
  const mut = (yml, job, check) => {
    const re = new RegExp(`(  ${job}:\\n(?:    .*\\n)*?)    runs-on: ubuntu-latest\\n`);
    const withRunner = extra === null
      ? yml.replace(re, '$1    runs-on: self-hosted\n')
      : yml.replace(re, `$1    runs-on: ubuntu-latest\n${extra}`);
    assert.notEqual(withRunner, yml, `${job} fixture`);
    assert.ok(check(withRunner).length > 0, `${what} on ${job}`);
  };
  for (const job of ['gate', 'publish', 'tag']) test(`checkPublish rejects ${what} on the ${job} job`, () => mut(publishYml(), job, checkPublish));
  test(`checkReleasePr rejects ${what} on the version job`, () => mut(releasePr(), 'version', checkReleasePr));
}

// ---- codeql.yml ----
const CRON = '    - cron: "17 3 * * 1"';
const codeqlYml = ({
  on = `on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n${CRON}`,
  top = 'permissions:\n  contents: read',
  perms = '      contents: read\n      security-events: write',
  steps = '',
  keys = '',
  init = `      - uses: github/codeql-action/init@${SHA} # v4.39.6\n        with:\n          languages: javascript-typescript\n          build-mode: none`,
  analyze = `      - uses: github/codeql-action/analyze@${SHA} # v4.39.6`,
} = {}) => `name: CodeQL

${on}

${top}

concurrency:
  group: codeql-\${{ github.ref }}
  cancel-in-progress: \${{ github.ref != 'refs/heads/main' }}

jobs:
  analyze:
    runs-on: ubuntu-latest${keys}
    permissions:
${perms}
    steps:
${CO()}
${init}
${analyze}${steps}
`;

test('checkCodeql accepts a valid workflow', () => {
  assert.deepEqual(checkCodeql(codeqlYml()), []);
});

test('checkCodeql accepts the triggers in another order and ignores comments', () => {
  const on = `on:\n  schedule:\n    # weekly\n${CRON}\n  push:\n    branches: [main]\n  pull_request:`;
  assert.deepEqual(checkCodeql(codeqlYml({ on, steps: '\n      # - run: npm publish' })), []);
});

const badCq = (name, text) => test(`checkCodeql rejects ${name}`, () => assert.ok(checkCodeql(text).length > 0, name));

badCq('a missing schedule', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]' }));
badCq('a schedule without a cron', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:' }));
badCq('an empty cron', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n    - cron: ""' }));
badCq('two crons', codeqlYml({ on: `on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n${CRON}\n${CRON}` }));
badCq('a missing pull_request', codeqlYml({ on: `on:\n  push:\n    branches: [main]\n  schedule:\n${CRON}` }));
badCq('a missing push', codeqlYml({ on: `on:\n  pull_request:\n  schedule:\n${CRON}` }));
badCq('a push to another branch', codeqlYml({ on: `on:\n  pull_request:\n  push:\n    branches: [dev]\n  schedule:\n${CRON}` }));
badCq('a pull_request_target trigger', codeqlYml({ on: `on:\n  pull_request_target:\n  push:\n    branches: [main]\n  schedule:\n${CRON}` }));
badCq('a workflow_dispatch trigger', codeqlYml({ on: `on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n${CRON}\n  workflow_dispatch:` }));
badCq('a duplicate on key', codeqlYml().replace('\njobs:', '\non:\n  push:\n\njobs:'));
badCq('flow-style permissions', codeqlYml().replace('    permissions:\n      contents: read\n      security-events: write', '    permissions: { contents: read, security-events: write }'));
badCq('security-events at top level', codeqlYml({ top: 'permissions:\n  contents: read\n  security-events: write' }));
badCq('a missing top-level permissions block', codeqlYml({ top: '' }));
badCq('write-all permissions', codeqlYml({ top: 'permissions: write-all' }));
badCq('read-all permissions', codeqlYml({ top: 'permissions: read-all' }));
badCq('no security-events on analyze', codeqlYml({ perms: '      contents: read' }));
badCq('security-events: read on analyze', codeqlYml({ perms: '      contents: read\n      security-events: read' }));
badCq('contents: write on analyze', codeqlYml({ perms: '      contents: write\n      security-events: write' }));
badCq('an extra permission on analyze', codeqlYml({ perms: '      contents: read\n      security-events: write\n      actions: read' }));
badCq('id-token on analyze', codeqlYml({ perms: '      contents: read\n      security-events: write\n      id-token: write' }));
badCq('quoted security-events outside analyze', codeqlYml({ top: 'permissions:\n  contents: read\n  "security-events": write' }));
badCq('a second job with security-events', codeqlYml() + '  other:\n    runs-on: ubuntu-latest\n    permissions:\n      security-events: write\n    steps:\n      - run: echo hi\n');
badCq('an unpinned init', codeqlYml({ init: '      - uses: github/codeql-action/init@v4\n        with:\n          languages: javascript-typescript\n          build-mode: none' }));
badCq('an unpinned analyze', codeqlYml({ analyze: '      - uses: github/codeql-action/analyze@v4' }));
badCq('a folded uses', codeqlYml({ analyze: '      - uses: >-\n          github/codeql-action/analyze@v4' }));
badCq('another language', codeqlYml({ init: `      - uses: github/codeql-action/init@${SHA} # v4.39.6\n        with:\n          languages: python\n          build-mode: none` }));
badCq('an extra language', codeqlYml({ init: `      - uses: github/codeql-action/init@${SHA} # v4.39.6\n        with:\n          languages: javascript-typescript, python\n          build-mode: none` }));
badCq('build-mode autobuild', codeqlYml({ init: `      - uses: github/codeql-action/init@${SHA} # v4.39.6\n        with:\n          languages: javascript-typescript\n          build-mode: autobuild` }));
badCq('an init with an extra input', codeqlYml({ init: `      - uses: github/codeql-action/init@${SHA} # v4.39.6\n        with:\n          languages: javascript-typescript\n          build-mode: none\n          config-file: ./x.yml` }));
badCq('a missing init', codeqlYml({ init: '' }));
badCq('a missing analyze', codeqlYml({ analyze: '' }));
badCq('a checkout without persist-credentials false', codeqlYml().replace('persist-credentials: false', 'persist-credentials: true'));
badCq('an extra run step', codeqlYml({ steps: '\n      - run: echo hi' }));
badCq('an extra action step', codeqlYml({ steps: `\n      - uses: actions/setup-node@${SHA} # v7.2.0` }));
badCq('a job container', codeqlYml({ keys: '\n    container: node:24' }));
badCq('a job services block', codeqlYml({ keys: '\n    services:\n      pg:\n        image: postgres' }));
badCq('a job env block', codeqlYml({ keys: '\n    env:\n      X: y' }));
badCq('another runner', codeqlYml().replace('ubuntu-latest', 'self-hosted'));
badCq('a top-level env', codeqlYml().replace('\njobs:', '\nenv:\n  X: y\n\njobs:'));
for (const cmd of ['npm publish', 'pnpm publish', 'pnpm release', 'changeset publish']) {
  badCq(`publish command ${cmd}`, codeqlYml({ steps: `\n      - run: ${cmd}` }));
}
for (const tok of ['NPM_TOKEN: x', 'NODE_AUTH_TOKEN: x', '_authToken=x', 'X: ${{ secrets.OTHER }}', 'secrets: inherit']) {
  badCq(`credential ${tok}`, codeqlYml({ steps: `\n      - run: echo\n        env:\n          ${tok}` }));
}

badCq('a every-minute cron', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n    - cron: "* * * * *"' }));
badCq('a daily cron', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n    - cron: "17 3 * * *"' }));
badCq('a monthly cron', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n    - cron: "17 3 1 * 1"' }));
badCq('a multi-day cron', codeqlYml({ on: 'on:\n  pull_request:\n  push:\n    branches: [main]\n  schedule:\n    - cron: "17 3 * * 1,3"' }));
badCq('a missing concurrency block', codeqlYml().replace(/concurrency:\n.*\n.*\n\n/, ''));
badCq('another concurrency group', codeqlYml().replace('group: codeql-', 'group: other-'));
badCq('a concurrency block with extra keys', codeqlYml().replace('\njobs:', '\n  x: y\njobs:'));

test('checkCodeql accepts a step name: like checkPublish / checkDocs', () => {
  const analyze = `      - name: Analyze\n        uses: github/codeql-action/analyze@${SHA} # v4.39.6`;
  assert.deepEqual(checkCodeql(codeqlYml({ analyze })), []);
});

const baseline = ({ perms = 'permissions:\n  contents: read\n', jobExtra = '', step = `      - uses: actions/checkout@${SHA} # v7.0.1`, job = 'build' } = {}) => `name: x
on:
  push:
    branches: [main]
${perms}
jobs:
  ${job}:
    runs-on: ubuntu-latest${jobExtra}
    steps:
${step}
`;

test('checkBaseline accepts a plain pinned workflow', () => {
  assert.deepEqual(checkBaseline(baseline(), 'ci.yml'), []);
});

test('checkBaseline rejects unpinned and local actions in any file', () => {
  assert.ok(checkBaseline(baseline({ step: '      - uses: actions/checkout@v4' }), 'ci.yml').length > 0);
  assert.ok(checkBaseline(baseline({ step: '      - uses: ./.github/actions/x' }), 'future.yml').length > 0);
  assert.ok(checkBaseline(baseline({ step: '      - uses: "actions/checkout@main"' }), 'future.yml').length > 0);
});

test('checkBaseline allows id-token only in publish.yml publish and docs.yml deploy', () => {
  const tok = '\n    permissions:\n      id-token: write';
  assert.deepEqual(checkBaseline(baseline({ job: 'publish', jobExtra: tok }), 'publish.yml'), []);
  assert.deepEqual(checkBaseline(baseline({ job: 'deploy', jobExtra: tok }), 'docs.yml'), []);
  assert.ok(checkBaseline(baseline({ job: 'build', jobExtra: tok }), 'ci.yml').length > 0);
  assert.ok(checkBaseline(baseline({ job: 'build', jobExtra: tok }), 'publish.yml').length > 0);
  assert.ok(checkBaseline(baseline({ job: 'publish', jobExtra: tok }), 'docs.yml').length > 0);
  assert.ok(checkBaseline(baseline({ perms: 'permissions:\n  id-token: write\n' }), 'publish.yml').length > 0);
  assert.ok(checkBaseline(baseline({ job: 'build', jobExtra: '\n    permissions: { id-token: write }' }), 'ci.yml').length > 0);
});

test('checkBaseline rejects publish commands outside publish.yml, also in a block scalar', () => {
  for (const cmd of ['npm publish', 'pnpm publish --tag x', 'pnpm release', 'npx changeset publish', 'yarn npm publish']) {
    assert.ok(checkBaseline(baseline({ step: `      - run: ${cmd}` }), 'ci.yml').length > 0, cmd);
    assert.ok(checkBaseline(baseline({ step: `      - run: |\n          echo hi\n          ${cmd}` }), 'ci.yml').length > 0, cmd);
  }
  assert.deepEqual(checkBaseline(baseline({ step: '      - run: node scripts/publish.mjs --dry-run' }), 'ci.yml'), []);
  assert.deepEqual(checkBaseline(baseline({ step: '      - run: npm publish x.tgz' }), 'publish.yml'), []);
});

test('checkBaseline rejects npm credentials and non-GITHUB_TOKEN secrets', () => {
  assert.ok(checkBaseline(baseline({ step: '      - run: echo\n        env:\n          NODE_AUTH_TOKEN: x' }), 'ci.yml').length > 0);
  assert.ok(checkBaseline(baseline({ step: '      - run: echo\n        env:\n          T: ${{ secrets.NPM_TOKEN }}' }), 'ci.yml').length > 0);
  assert.ok(checkBaseline(baseline({ step: '      - run: echo\n        env:\n          T: ${{ secrets.OTHER }}' }), 'future.yml').length > 0);
  assert.deepEqual(checkBaseline(baseline({ step: '      - run: echo\n        env:\n          T: ${{ secrets.GITHUB_TOKEN }}' }), 'ci.yml'), []);
});

test('checkBaseline requires a top-level permissions block', () => {
  assert.ok(checkBaseline(baseline({ perms: '' }), 'ci.yml').length > 0);
  assert.ok(checkBaseline(baseline({ perms: '', jobExtra: '\n    permissions:\n      contents: read' }), 'ci.yml').length > 0);
});

// --- phase 7c review fixes ---

// C1 / H2: changesets/action v2 input names, exact `with:` allowlist, no publish input, no token env.
for (const [what, inputs] of [
  ['the v1 version input', '          version: pnpm version-packages'],
  ['the v1 title input', RP_INPUTS.replace('pr-title:', 'title:')],
  ['the v1 commit input', RP_INPUTS.replace('commit-message:', 'commit:')],
  ['a publish-script input', `${RP_INPUTS}\n          publish-script: node scripts/anything.mjs`],
  ['a publish input', `${RP_INPUTS}\n          publish: node scripts/anything.mjs`],
  ['a github-token input', `${RP_INPUTS}\n          github-token: \${{ github.token }}`],
  ['another version-script', RP_INPUTS.replace('pnpm version-packages', 'node evil.mjs')],
  ['an expression in pr-title', RP_INPUTS.replace('"chore(release): version packages"', '${{ github.event.head_commit.message }}')],
  ['a missing commit-message', RP_INPUTS.split('\n').slice(0, 2).join('\n')],
]) {
  bad(what, releasePr({ inputs }));
}
test('checkReleasePr names the publish-script input explicitly', () => {
  const v = checkReleasePr(releasePr({ inputs: `${RP_INPUTS}\n          publish-script: node scripts/x.mjs` }));
  assert.ok(v.some((m) => /publish(?:-script)? input/.test(m)), v.join('\n'));
});
bad('a GITHUB_TOKEN env on the changesets step', releasePr({ extra: '\n        env:\n          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}' }));
// L9: the action pushes through the GitHub API (push-with-git-cli false): no persisted git credentials.
bad('a checkout with persisted credentials', releasePr({ checkout: `      - uses: actions/checkout@${SHA} # v7.0.1` }));
// L2 (security): no pnpm cache in the job holding a write token.
bad('a pnpm cache on setup-node', releasePr({ node: `      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          cache: pnpm` }));
bad('an extra step', releasePr({ extra: '\n      - run: echo hi' }));
bad('an extra job key', base.replace('    runs-on: ubuntu-latest\n', '    runs-on: ubuntu-latest\n    env:\n      X: y\n'));

// M3: a step name and a quoted run on the gate's publish.mjs steps are fine; other modes are not.
test('checkPublish accepts a named and a quoted publish.mjs step in the gate', () => {
  const text = publishYml()
    .replace('      - run: node scripts/publish.mjs --dry-run', '      - name: Dry run\n        run: node scripts/publish.mjs --dry-run')
    .replace('      - run: node scripts/publish.mjs --pack-only "$RUNNER_TEMP/release"', "      - run: 'node scripts/publish.mjs --pack-only \"$RUNNER_TEMP/release\"'");
  assert.deepEqual(checkPublish(text), []);
});
test('checkPublish explains a bad gate publish.mjs step', () => {
  const v = checkPublish(publishYml({ gateExtra: '\n      - name: x\n        run: node scripts/publish.mjs --publish-dir x' }));
  assert.ok(v.some((m) => /gate job may run publish\.mjs only/.test(m)), v.join('\n'));
});
badPub('publish.mjs inside a gate run block', publishYml({ gateExtra: '\n      - run: |\n          node scripts/publish.mjs --dry-run\n          node scripts/publish.mjs --publish-dir x' }));
// L2 (security): the gate produces the published bytes: no dependency cache.
badPub('a pnpm cache in the gate', publishYml({ gateExtra: `\n      - uses: actions/setup-node@${SHA} # v7.2.0\n        with:\n          node-version: 24\n          cache: pnpm` }));
badPub('actions/cache in the gate', publishYml({ gateExtra: `\n      - uses: actions/cache@${SHA} # v4\n        with:\n          path: x\n          key: y` }));
// L11: the gate runs check-workflows and check-docs-hygiene.
badPub('a gate without check-docs-hygiene', publishYml().replace('      - run: node scripts/check-docs-hygiene.mjs\n', ''));
badPub('a gate without check-workflows', publishYml().replace('      - run: node scripts/check-workflows.mjs\n', ''));
// L4: --publish-dir must be the download-artifact path.
badPub('a publish-dir that is not the download path', publishYml({ pubRun: '      - run: node scripts/publish.mjs --publish-dir "$RUNNER_TEMP/other"' }));
badPub('a cwd publish-dir with a runner.temp download path', publishYml({ pubRun: '      - run: node scripts/publish.mjs --publish-dir release' }));
test('checkPublish accepts ${RUNNER_TEMP} and a matching relative path', () => {
  assert.deepEqual(checkPublish(publishYml({ pubRun: '      - run: node scripts/publish.mjs --publish-dir "${RUNNER_TEMP}/release"' })), []);
  const rel = publishYml({ pubRun: '      - run: node scripts/publish.mjs --publish-dir release' }).replace(
    '          name: release-tarballs\n          path: ${{ runner.temp }}/release\n      - run: npm',
    '          name: release-tarballs\n          path: release\n      - run: npm',
  );
  assert.deepEqual(checkPublish(rel), []);
});

// L2: the bare word "secrets" in a comment or a step name is not a secret use; expressions and secrets: are.
test('checkBaseline ignores the word secrets outside expressions', () => {
  for (const step of [
    '      - run: node scripts/check-docs-hygiene.mjs # emails / secrets',
    '      - name: Scan for secrets\n        run: echo ok',
    '      - run: pnpm --filter auth-server dev:secrets',
  ]) {
    assert.deepEqual(checkBaseline(baseline({ step }), 'ci.yml'), [], step);
  }
});
test('checkBaseline still rejects secret expressions and secrets: keys', () => {
  for (const step of [
    '      - run: echo\n        env:\n          T: ${{ secrets.OTHER }} # c',
    "      - run: echo\n        env:\n          T: ${{ secrets['OTHER'] }}",
    '      - run: echo\n        env:\n          T: ${{ toJSON(secrets) }}',
    '      - run: echo ${{ secrets.OTHER }}',
    '      - uses: ./x\n        secrets: inherit',
  ]) {
    assert.ok(checkBaseline(baseline({ step }), 'ci.yml').some((m) => /secrets\.GITHUB_TOKEN/.test(m)), step);
  }
});
// L3: only publish.yml may run publish.mjs --publish-dir / --pack-only.
test('checkBaseline rejects publish.mjs --publish-dir and --pack-only outside publish.yml', () => {
  for (const cmd of ['node scripts/publish.mjs --publish-dir x', 'node scripts/publish.mjs --pack-only "$RUNNER_TEMP/r"']) {
    assert.ok(checkBaseline(baseline({ step: `      - run: ${cmd}` }), 'ci.yml').length > 0, cmd);
    assert.deepEqual(checkBaseline(baseline({ step: `      - run: ${cmd}` }), 'publish.yml'), [], cmd);
  }
});
// L1: one violation is reported once (the dedicated checks include the baseline).
test('checkDocs reports an unpinned action once', () => {
  const v = checkDocs(docsYml().replace(`actions/deploy-pages@${SHA}`, 'actions/deploy-pages@v5'));
  assert.equal(v.filter((m) => /not pinned/.test(m)).length, 1, v.join('\n'));
});
test('checkReleasePr reports an npm credential once', () => {
  const v = checkReleasePr(releasePr({ extra: '\n        env:\n          NPM_TOKEN: x' }));
  assert.equal(v.filter((m) => /npm credential/.test(m)).length, 1, v.join('\n'));
});

const jobOf = (...steps) => ['  build:', '    steps:', ...steps.join('\n').split('\n')];
const NO_CREDENTIALS = '        with:\n          persist-credentials: false';
const checkoutViolation = ['build job: checkout must set persist-credentials: false'];

for (const [name, first] of [
  ['a name', '      - name: Checkout'],
  ['an id', '      - id: co'],
  ['a quoted name', '      - "name": Checkout'],
]) {
  const step = `${first}\n        uses: actions/checkout@${SHA}`;
  test(`checkoutsWithoutCredentials reports a step starting with ${name}, despite a later checkout that has it`, () => {
    assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(step, CO())), checkoutViolation);
  });
  test(`checkoutsWithoutCredentials accepts a step starting with ${name} that sets it`, () => {
    assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(`${step}\n${NO_CREDENTIALS}`)), []);
  });
}

test('checkoutsWithoutCredentials accepts the setting written before uses:', () => {
  const step = `      - name: Checkout\n${NO_CREDENTIALS}\n        uses: actions/checkout@${SHA}`;
  assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(step)), []);
});

test('checkoutsWithoutCredentials does not borrow the setting of an earlier step', () => {
  const step = `      - name: Checkout\n        uses: actions/checkout@${SHA}`;
  assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(CO(), step)), checkoutViolation);
});

const LONE_DASH = `      -\n        name: again\n        uses: actions/checkout@${SHA}`;
test('checkoutsWithoutCredentials reports a step opened by a lone dash after a safe one', () => {
  assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(CO(), LONE_DASH)), checkoutViolation);
});
test('checkoutsWithoutCredentials accepts a step opened by a lone dash that sets it', () => {
  assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(`${LONE_DASH}\n${NO_CREDENTIALS}`)), []);
});

test('checkoutsWithoutCredentials is not cut short by a comment at a lower indent', () => {
  const step = `      - name: Checkout\n  # note\n        uses: actions/checkout@${SHA}\n# note\n${NO_CREDENTIALS}`;
  assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(step)), []);
});

for (const [where, lines] of [
  ['under env:', '        env:\n          persist-credentials: false'],
  ['in a block scalar', '        env:\n          NOTE: |\n            persist-credentials: false'],
  ['nested under another input of with:', '        with:\n          sparse-checkout: |\n            persist-credentials: false'],
]) {
  test(`checkoutsWithoutCredentials does not accept the setting ${where}`, () => {
    const step = `      - name: Checkout\n${lines}\n        uses: actions/checkout@${SHA}`;
    assert.deepEqual(checkoutsWithoutCredentials('build', jobOf(step)), checkoutViolation);
  });
}
