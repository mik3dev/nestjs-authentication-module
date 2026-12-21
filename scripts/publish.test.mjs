import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PUBLISH_ORDER,
  parseViewResult,
  pendingChangesets,
  planPublish,
  publishArgs,
  runRelease,
} from './publish.mjs';

const at = (version, over = {}) => PUBLISH_ORDER.map((name) => ({ name, version: over[name] ?? version }));
const none = () => false;

test('PUBLISH_ORDER is the dependency order', () => {
  assert.deepEqual(PUBLISH_ORDER, ['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth']);
});

test('planPublish returns the four in PUBLISH_ORDER when nothing is published', () => {
  const shuffled = [...at('1.0.0-alpha.1')].reverse();
  assert.deepEqual(planPublish(shuffled, none), at('1.0.0-alpha.1'));
});

test('planPublish drops already-published packages', () => {
  const published = (name, version) => version === '1.0.0-alpha.1' && ['@mik3dev/auth-crypto', '@mik3dev/auth-password'].includes(name);
  assert.deepEqual(
    planPublish(at('1.0.0-alpha.1'), published).map((p) => p.name),
    ['@mik3dev/auth-envelope', '@mik3dev/nestjs-auth'],
  );
});

test('planPublish returns nothing when all are published', () => {
  assert.deepEqual(planPublish(at('1.0.0-alpha.1'), () => true), []);
});

test('planPublish throws when the fixed group versions differ', () => {
  assert.throws(() => planPublish(at('1.0.0-alpha.1', { '@mik3dev/auth-envelope': '1.0.0-alpha.2' }), none), /versions differ in the fixed group/);
});

test('planPublish throws on a version outside 1.0.0-alpha.N in pre mode', () => {
  assert.throws(() => planPublish(at('1.0.1-alpha.0'), none), /version is not 1\.0\.0-alpha\.N/);
  assert.throws(() => planPublish(at('2.0.0-alpha.0'), none), /version is not 1\.0\.0-alpha\.N/);
  assert.throws(() => planPublish(at('1.0.0'), none, { preMode: true }), /version is not 1\.0\.0-alpha\.N/);
});

test('planPublish skips the alpha line check outside pre mode', () => {
  assert.equal(planPublish(at('1.0.0'), none, { preMode: false }).length, 4);
});

test('planPublish throws when a package of the group is missing or unknown', () => {
  assert.throws(() => planPublish(at('1.0.0-alpha.1').slice(1), none), /fixed group/);
  assert.throws(() => planPublish([...at('1.0.0-alpha.1'), { name: 'other', version: '1.0.0-alpha.1' }], none), /fixed group/);
});

test('pendingChangesets keeps only changeset markdown files', () => {
  assert.deepEqual(
    pendingChangesets(['.changeset/README.md', '.changeset/config.json', '.changeset/pre.json', '.changeset/x.md']),
    ['.changeset/x.md'],
  );
});

test('pendingChangesets ignores consumed pre-mode changesets in .changeset/pre/', () => {
  assert.deepEqual(pendingChangesets(['.changeset/pre/old.md', '.changeset/new.md']), ['.changeset/new.md']);
});

test('parseViewResult: printed version = published, empty = not, E404 = not, other errors abort', () => {
  assert.equal(parseViewResult({ status: 0, stdout: '1.0.0-alpha.1\n', stderr: '' }, '1.0.0-alpha.1'), true);
  assert.equal(parseViewResult({ status: 0, stdout: '', stderr: '' }, '1.0.0-alpha.1'), false);
  assert.equal(parseViewResult({ status: 1, stdout: '', stderr: 'npm error code E404\nnpm error 404 Not Found' }, '1.0.0-alpha.1'), false);
  assert.throws(() => parseViewResult({ status: 1, stdout: '', stderr: 'npm error code ETIMEDOUT' }, '1.0.0-alpha.1'), /npm view failed/);
  assert.throws(() => parseViewResult({ status: 0, stdout: '9.9.9\n', stderr: '' }, '1.0.0-alpha.1'), /npm view failed/);
});

test('publishArgs publishes the tarball with provenance, public access and the alpha tag', () => {
  assert.deepEqual(publishArgs('/t/x.tgz'), ['publish', '/t/x.tgz', '--access', 'public', '--tag', 'alpha', '--provenance', '--no-git-checks']);
});

/** Fake deps for runRelease: records pack / publish calls, never touches the network. */
function fakes(over = {}) {
  const calls = [];
  const logs = [];
  return {
    calls,
    logs,
    deps: {
      dryRun: false,
      env: { GITHUB_ACTIONS: 'true' },
      changesetFiles: ['.changeset/README.md', '.changeset/config.json', '.changeset/pre.json'],
      preMode: true,
      pkgs: at('1.0.0-alpha.1'),
      published: none,
      pack: (name) => {
        calls.push(['pack', name]);
        return `/tmp/${name}.tgz`;
      },
      publish: (tarball) => calls.push(['publish', tarball]),
      log: (m) => logs.push(m),
      ...over,
    },
  };
}

test('runRelease refuses with a pending changeset and runs nothing', () => {
  const { deps, calls, logs } = fakes({ changesetFiles: ['.changeset/x.md'] });
  assert.equal(runRelease(deps), 1);
  assert.deepEqual(calls, []);
  assert.match(logs.join('\n'), /pending changesets/);
});

test('runRelease refuses a real publish outside GitHub Actions', () => {
  const { deps, calls } = fakes({ env: {} });
  assert.equal(runRelease(deps), 1);
  assert.deepEqual(calls, []);
});

test('runRelease --dry-run plans only: no published check, no pack, no publish', () => {
  let checked = false;
  const { deps, calls, logs } = fakes({ dryRun: true, env: {}, published: () => (checked = true) });
  assert.equal(runRelease(deps), 0);
  assert.equal(checked, false);
  assert.deepEqual(calls, []);
  assert.match(logs.join('\n'), /published check skipped/);
});

test('runRelease packs then publishes each planned package in order', () => {
  const { deps, calls } = fakes();
  assert.equal(runRelease(deps), 0);
  assert.deepEqual(
    calls,
    PUBLISH_ORDER.flatMap((n) => [
      ['pack', n],
      ['publish', `/tmp/${n}.tgz`],
    ]),
  );
});

test('runRelease stops on the first failure', () => {
  const { deps, calls } = fakes({
    publish: (tarball) => {
      calls.push(['publish', tarball]);
      if (tarball.includes('auth-password')) throw new Error('boom');
    },
  });
  assert.equal(runRelease(deps), 1);
  assert.deepEqual(calls.at(-1), ['publish', '/tmp/@mik3dev/auth-password.tgz']);
  assert.equal(calls.filter(([k]) => k === 'pack').length, 2);
});

test('runRelease fails closed when the published check errors', () => {
  const { deps, calls } = fakes({
    published: () => {
      throw new Error('npm view failed');
    },
  });
  assert.equal(runRelease(deps), 1);
  assert.deepEqual(calls, []);
});

test('runRelease fails on an invalid plan (versions differ)', () => {
  const { deps, calls } = fakes({ pkgs: at('1.0.0-alpha.1', { '@mik3dev/nestjs-auth': '1.0.0-alpha.2' }) });
  assert.equal(runRelease(deps), 1);
  assert.deepEqual(calls, []);
});
