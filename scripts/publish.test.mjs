import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PUBLISH_ORDER,
  changesetReleaseCount,
  checkPublishConfig,
  npmVersionOk,
  parseArgs,
  parseViewResult,
  pendingChangesets,
  planPublish,
  publishArgs,
  registryEnvProblem,
  releaseGuard,
  runDryRun,
  runPackOnly,
  runPublishDir,
  viewArgs,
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

test('planPublish outside pre mode accepts only a stable version', () => {
  for (const v of ['1.0.0', '1.0.1', '1.10.0', '2.0.0', '12.3.45']) assert.deepEqual(planPublish(at(v), none, { preMode: false }), at(v));
  for (const v of ['1.0.0-alpha.4', '1.1.0-beta.0', '0.9.0', '1.0', '1.0.0+build', '01.0.0', '1.0.0\n', 'latest']) {
    assert.throws(() => planPublish(at(v), none, { preMode: false }), /version is not a stable X\.Y\.Z/, v);
  }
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

test('publishArgs: npm publish of the tarball with provenance, public access, the latest tag, a pinned registry, no scripts', () => {
  assert.deepEqual(publishArgs('/t/x.tgz'), [
    'publish',
    '/t/x.tgz',
    '--provenance',
    '--access',
    'public',
    '--tag',
    'latest',
    '--registry=https://registry.npmjs.org/',
    '--@mik3dev:registry=https://registry.npmjs.org/',
    '--ignore-scripts',
  ]);
});

test('npmVersionOk needs npm >= 11.5.1', () => {
  for (const v of ['11.5.1', '11.5.2', '11.6.0', '12.0.0', '11.10.0\n']) assert.equal(npmVersionOk(v), true, v);
  for (const v of ['11.5.0', '11.4.9', '10.9.9', '9.0.0', '', 'x', '11.5']) assert.equal(npmVersionOk(v), false, v);
});

test('parseArgs accepts exactly one mode', () => {
  assert.deepEqual(parseArgs(['--dry-run']), { mode: 'dry-run' });
  assert.deepEqual(parseArgs(['--pack-only', '/o']), { mode: 'pack-only', dir: '/o' });
  assert.deepEqual(parseArgs(['--publish-dir', '/d']), { mode: 'publish-dir', dir: '/d' });
  for (const bad of [[], ['--pack-only'], ['--publish-dir'], ['--dry-run', '--pack-only', '/o'], ['--bogus'], ['--dry-run', 'x']]) {
    assert.equal(parseArgs(bad), null, bad.join(' '));
  }
});

const CLEAN = ['.changeset/README.md', '.changeset/config.json', '.changeset/pre.json'];
const PRE = { mode: 'pre', tag: 'alpha' };
const base = (over = {}) => ({ changesetFiles: CLEAN, preState: PRE, pkgs: at('1.0.0-alpha.1'), ...over });

test('releaseGuard returns the full plan for a clean pre-mode tree', () => {
  assert.deepEqual(releaseGuard(base()), at('1.0.0-alpha.1'));
});

test('releaseGuard refuses a pending changeset', () => {
  assert.throws(() => releaseGuard(base({ changesetFiles: [...CLEAN, '.changeset/x.md'] })), /pending changesets/);
});

test('releaseGuard returns the full plan for a stable tree (no .changeset/pre.json)', () => {
  assert.deepEqual(releaseGuard(base({ preState: null, pkgs: at('1.0.0') })), at('1.0.0'));
});

test('releaseGuard refuses a version that does not match the pre state', () => {
  assert.throws(() => releaseGuard(base({ preState: null })), /version is not a stable X\.Y\.Z: 1\.0\.0-alpha\.1/);
  assert.throws(() => releaseGuard(base({ pkgs: at('1.0.0') })), /version is not 1\.0\.0-alpha\.N: 1\.0\.0/);
});

test('releaseGuard refuses a pre.json that is not in pre mode, whatever the version', () => {
  for (const preState of [{ mode: 'exit', tag: 'alpha' }, {}, undefined, 'pre']) {
    for (const v of ['1.0.0-alpha.1', '1.0.0']) {
      assert.throws(() => releaseGuard(base({ preState, pkgs: at(v) })), /merge the Version Packages PR/, `${JSON.stringify(preState)} ${v}`);
    }
  }
});

test('releaseGuard refuses a pending changeset on the stable line too', () => {
  assert.throws(() => releaseGuard(base({ preState: null, pkgs: at('1.0.0'), changesetFiles: [...CLEAN, '.changeset/x.md'] })), /pending changesets/);
});

test('releaseGuard refuses versions outside the group rules', () => {
  assert.throws(() => releaseGuard(base({ pkgs: at('1.0.0-alpha.1', { '@mik3dev/nestjs-auth': '1.0.0-alpha.2' }) })), /versions differ/);
});

const logger = () => {
  const logs = [];
  return { logs, log: (m) => logs.push(m) };
};

test('runDryRun plans only (no network, no side effects)', () => {
  const { logs, log } = logger();
  assert.equal(runDryRun({ ...base(), log }), 0);
  assert.match(logs.join('\n'), /published check skipped/);
  assert.equal(logs.filter((l) => /would publish/.test(l)).length, 4);
});

test('runDryRun refuses with a pending changeset', () => {
  const { logs, log } = logger();
  assert.equal(runDryRun({ ...base({ changesetFiles: ['.changeset/x.md'] }), log }), 1);
  assert.match(logs.join('\n'), /pending changesets/);
});

/** pack-only fakes: tarballs are names, manifests and hashes derive from them. */
function packFakes(over = {}) {
  const calls = [];
  const { logs, log } = logger();
  return {
    calls,
    logs,
    deps: {
      ...base(),
      pack: (name) => {
        calls.push(['pack', name]);
        return `${name.replace('@mik3dev/', '')}.tgz`;
      },
      manifestOf: (file) => ({ name: `@mik3dev/${file.replace('.tgz', '')}`, version: '1.0.0-alpha.1', dependencies: {}, publishConfig: { access: 'public', provenance: true } }),
      hash: (file) => `sha-${file}`,
      writePlan: (plan) => calls.push(['writePlan', plan]),
      log,
      ...over,
    },
  };
}

test('runPackOnly packs the four in order and writes the plan with hashes', () => {
  const { deps, calls } = packFakes();
  assert.equal(runPackOnly(deps), 0);
  assert.deepEqual(calls.slice(0, 4), PUBLISH_ORDER.map((n) => ['pack', n]));
  const [, plan] = calls[4];
  assert.deepEqual(plan.map((p) => p.name), PUBLISH_ORDER);
  assert.deepEqual(plan[0], { name: '@mik3dev/auth-crypto', version: '1.0.0-alpha.1', file: 'auth-crypto.tgz', sha256: 'sha-auth-crypto.tgz' });
});

test('runPackOnly fails on a workspace: range in a packed manifest', () => {
  const { deps, calls } = packFakes({
    manifestOf: (file) => ({ name: `@mik3dev/${file.replace('.tgz', '')}`, version: '1.0.0-alpha.1', peerDependencies: { x: 'workspace:^' } }),
  });
  assert.equal(runPackOnly(deps), 1);
  assert.equal(calls.some(([k]) => k === 'writePlan'), false);
});

test('runPackOnly fails when a packed manifest does not match the package', () => {
  const { deps } = packFakes({ manifestOf: () => ({ name: '@mik3dev/auth-crypto', version: '9.9.9' }) });
  assert.equal(runPackOnly(deps), 1);
});

test('runPackOnly refuses a pending changeset before packing', () => {
  const { deps, calls } = packFakes({ changesetFiles: ['.changeset/x.md'] });
  assert.equal(runPackOnly(deps), 1);
  assert.deepEqual(calls, []);
});

test('runPackOnly stops when pack throws', () => {
  const { deps, calls } = packFakes({
    pack: (name) => {
      calls.push(['pack', name]);
      throw new Error('boom');
    },
  });
  assert.equal(runPackOnly(deps), 1);
  assert.equal(calls.length, 1);
});

const goodPlan = () =>
  PUBLISH_ORDER.map((name) => ({ name, version: '1.0.0-alpha.1', file: `${name.replace('@mik3dev/', '')}.tgz`, sha256: `sha-${name.replace('@mik3dev/', '')}.tgz` }));

/** publish-dir fakes: records npm publish calls, never touches the network. */
function pubFakes(over = {}) {
  const calls = [];
  const { logs, log } = logger();
  return {
    calls,
    logs,
    deps: {
      ...base(),
      env: { GITHUB_ACTIONS: 'true' },
      npmVersion: '11.6.2',
      plan: goodPlan(),
      hash: (file) => `sha-${file}`,
      published: none,
      publish: (file) => calls.push(['publish', file]),
      sri: (file) => `sha512-${file}`,
      integrity: (name) => `sha512-${name.replace('@mik3dev/', '')}.tgz`,
      log,
      ...over,
    },
  };
}

test('runPublishDir publishes each tarball in order', () => {
  const { deps, calls } = pubFakes();
  assert.equal(runPublishDir(deps), 0);
  assert.deepEqual(calls, goodPlan().map((p) => ['publish', p.file]));
});

test('runPublishDir skips published versions', () => {
  const { deps, calls } = pubFakes({ published: (name) => name === '@mik3dev/auth-crypto' });
  assert.equal(runPublishDir(deps), 0);
  assert.deepEqual(calls.map(([, f]) => f), ['auth-password.tgz', 'auth-envelope.tgz', 'nestjs-auth.tgz']);
});

test('runPublishDir stops on the first failure', () => {
  const { deps, calls } = pubFakes({
    publish: (file) => {
      calls.push(['publish', file]);
      if (file === 'auth-password.tgz') throw new Error('boom');
    },
  });
  assert.equal(runPublishDir(deps), 1);
  assert.deepEqual(calls.map(([, f]) => f), ['auth-crypto.tgz', 'auth-password.tgz']);
});

const refuses = (name, over) =>
  test(`runPublishDir refuses ${name} and publishes nothing`, () => {
    const { deps, calls } = pubFakes(over);
    assert.equal(runPublishDir(deps), 1);
    assert.deepEqual(calls, []);
  });

refuses('outside GitHub Actions', { env: {} });
refuses('npm older than 11.5.1', { npmVersion: '11.5.0' });
refuses('a pending changeset', { changesetFiles: ['.changeset/x.md'] });
refuses('an alpha version without pre.json', { preState: null });
refuses('a tree between `pre exit` and the Version Packages PR', { preState: { mode: 'exit', tag: 'alpha' } });
refuses('a tarball whose hash changed', { hash: (f) => (f === 'nestjs-auth.tgz' ? 'other' : `sha-${f}`) });
refuses('a plan out of order', { plan: [...goodPlan()].reverse() });
refuses('a plan missing a package', { plan: goodPlan().slice(1) });
refuses('a plan version that differs from the checkout', { plan: goodPlan().map((p) => ({ ...p, version: '1.0.0-alpha.2' })) });
refuses('a plan file name with a path', { plan: goodPlan().map((p, i) => (i === 0 ? { ...p, file: '../x.tgz' } : p)) });
refuses('a plan that is not an array', { plan: { a: 1 } });
refuses('a failing published check', {
  published: () => {
    throw new Error('npm view failed');
  },
});

refuses('a project .npmrc in the checkout', { npmrc: true });

test('the repository has no project .npmrc', async () => {
  const { existsSync } = await import('node:fs');
  assert.equal(existsSync(new URL('../.npmrc', import.meta.url)), false);
});

test('projectNpmrc: a dangling .npmrc symlink counts as present', async () => {
  const { mkdtempSync, symlinkSync, writeFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { projectNpmrc } = await import('./publish.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'npmrc-'));
  try {
    assert.equal(projectNpmrc(dir), false);
    symlinkSync(join(dir, 'missing'), join(dir, '.npmrc'));
    assert.equal(projectNpmrc(dir), true);
    rmSync(join(dir, '.npmrc'));
    writeFileSync(join(dir, '.npmrc'), '');
    assert.equal(projectNpmrc(dir), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('runPublishDir treats a failed publish as done when a fresh registry read shows the version', () => {
  const reads = [];
  const { deps, calls, logs } = pubFakes({
    published: (name, version, preferOnline) => {
      reads.push([name, preferOnline === true]);
      return name === '@mik3dev/auth-password' && preferOnline === true;
    },
    publish: (file) => {
      calls.push(['publish', file]);
      if (file === 'auth-password.tgz') throw new Error('E403 cannot publish over the previously published versions');
    },
  });
  assert.equal(runPublishDir(deps), 0);
  assert.deepEqual(calls.map(([, f]) => f), ['auth-crypto.tgz', 'auth-password.tgz', 'auth-envelope.tgz', 'nestjs-auth.tgz']);
  assert.ok(reads.some(([n, fresh]) => n === '@mik3dev/auth-password' && fresh));
  assert.ok(logs.some((l) => /already published/.test(l)));
});

test('runPublishDir still fails when the fresh read does not show the version', () => {
  const { deps, calls } = pubFakes({
    publish: (file) => {
      calls.push(['publish', file]);
      if (file === 'auth-password.tgz') throw new Error('E403');
    },
  });
  assert.equal(runPublishDir(deps), 1);
  assert.deepEqual(calls.map(([, f]) => f), ['auth-crypto.tgz', 'auth-password.tgz']);
});

test('runPublishDir fails when the fresh read itself fails', () => {
  const { deps } = pubFakes({
    published: (_n, _v, preferOnline) => {
      if (preferOnline) throw new Error('npm view failed');
      return false;
    },
    publish: () => {
      throw new Error('E403');
    },
  });
  assert.equal(runPublishDir(deps), 1);
});

// --- phase 7c review fixes ---

const EMPTY = '---\n---\n';
const ONE = "---\n'@mik3dev/auth-crypto': patch\n---\n\nFix.\n";
const FOUR = `---\n${PUBLISH_ORDER.map((n) => `"${n}": minor`).join('\n')}\n---\n\nText.\n`;

test('changesetReleaseCount reads the front matter strictly', () => {
  assert.equal(changesetReleaseCount(EMPTY), 0);
  assert.equal(changesetReleaseCount('---\r\n---\r\n'), 0);
  assert.equal(changesetReleaseCount('---\n\n---\n\nNo release.\n'), 0);
  assert.equal(changesetReleaseCount(ONE), 1);
  assert.equal(changesetReleaseCount(FOUR), 4);
  assert.equal(changesetReleaseCount('---\n@mik3dev/auth-crypto: major\n---\n'), 1);
  for (const bad of ['', 'no front matter', '---\n', '---\nx: patch\n', "---\n'@mik3dev/auth-crypto': huge\n---\n", '---\n# c\n---\n', '---\nfoo\n---\n', ' ---\n---\n', null, 7]) {
    assert.equal(changesetReleaseCount(bad), null, String(bad));
  }
});

test('pendingChangesets drops empty changesets only when their text is read', () => {
  const texts = { '.changeset/empty.md': EMPTY, '.changeset/one.md': ONE, '.changeset/bad.md': 'garbage' };
  const files = ['.changeset/README.md', ...Object.keys(texts)];
  assert.deepEqual(pendingChangesets(files, (f) => texts[f]), ['.changeset/one.md', '.changeset/bad.md']);
  // no reader, or a reader that throws: every changeset counts (fail closed)
  assert.deepEqual(pendingChangesets(files), Object.keys(texts));
  assert.deepEqual(
    pendingChangesets(files, () => {
      throw new Error('EACCES');
    }),
    Object.keys(texts),
  );
});

test('releaseGuard passes with only empty changesets and refuses a non-empty one', () => {
  const readChangeset = (f) => (f === '.changeset/empty.md' ? EMPTY : ONE);
  assert.deepEqual(releaseGuard(base({ changesetFiles: [...CLEAN, '.changeset/empty.md'], readChangeset })), at('1.0.0-alpha.1'));
  assert.throws(() => releaseGuard(base({ changesetFiles: [...CLEAN, '.changeset/empty.md', '.changeset/one.md'], readChangeset })), /pending changesets.*one\.md/);
});

test('viewArgs pins the registry, never runs scripts and adds --prefer-online on the recheck', () => {
  const pin = ['--registry=https://registry.npmjs.org/', '--@mik3dev:registry=https://registry.npmjs.org/', '--ignore-scripts'];
  assert.deepEqual(viewArgs('@mik3dev/auth-crypto', '1.0.0-alpha.1', 'version'), ['view', '@mik3dev/auth-crypto@1.0.0-alpha.1', 'version', ...pin]);
  assert.deepEqual(viewArgs('@mik3dev/auth-crypto', '1.0.0-alpha.1', 'dist.integrity', true), [
    'view',
    '@mik3dev/auth-crypto@1.0.0-alpha.1',
    'dist.integrity',
    ...pin,
    '--prefer-online',
  ]);
});

test('registryEnvProblem refuses a registry override in the environment', () => {
  assert.equal(registryEnvProblem({ PATH: '/bin' }), null);
  assert.equal(registryEnvProblem({ npm_config_registry: 'https://registry.npmjs.org/' }), null);
  assert.equal(registryEnvProblem({ NPM_CONFIG_REGISTRY: 'https://registry.npmjs.org' }), null);
  for (const env of [
    { npm_config_registry: 'https://evil.example/' },
    { NPM_CONFIG_REGISTRY: 'http://registry.npmjs.org/' },
    { 'npm_config_@mik3dev:registry': 'https://evil.example/' },
    { 'NPM_CONFIG_@MIK3DEV:REGISTRY': 'https://evil.example/' },
    { npm_config_registry: '' },
  ]) {
    assert.match(registryEnvProblem(env) ?? '', /registry/, JSON.stringify(Object.keys(env)));
  }
});

refuses('a registry override in the environment', { env: { GITHUB_ACTIONS: 'true', npm_config_registry: 'https://evil.example/' } });

test('checkPublishConfig allows only access + provenance: true and no publish lifecycle scripts', () => {
  assert.equal(checkPublishConfig({ publishConfig: { access: 'public', provenance: true } }), null);
  assert.equal(checkPublishConfig({ publishConfig: { provenance: true }, scripts: { build: 'x', test: 'y' } }), null);
  for (const m of [
    {},
    { publishConfig: null },
    { publishConfig: { access: 'public' } },
    { publishConfig: { access: 'public', provenance: false } },
    { publishConfig: { access: 'public', provenance: 'true' } },
    { publishConfig: { access: 'restricted', provenance: true } },
    { publishConfig: { access: 'public', provenance: true, registry: 'https://evil.example/' } },
    { publishConfig: { access: 'public', provenance: true, tag: 'latest' } },
    { publishConfig: { provenance: true }, scripts: { prepublishOnly: 'x' } },
    { publishConfig: { provenance: true }, scripts: { publish: 'x' } },
    { publishConfig: { provenance: true }, scripts: { postpublish: 'x' } },
    { publishConfig: { provenance: true }, scripts: { prepublish: 'x' } },
  ]) {
    assert.ok(checkPublishConfig(m), JSON.stringify(m));
  }
});

test('runPackOnly refuses a packed manifest with a bad publishConfig', () => {
  const { deps, calls } = packFakes({
    manifestOf: (file) => ({ name: `@mik3dev/${file.replace('.tgz', '')}`, version: '1.0.0-alpha.1', publishConfig: { access: 'public', provenance: true, registry: 'https://evil.example/' } }),
  });
  assert.equal(runPackOnly(deps), 1);
  assert.equal(calls.some(([k]) => k === 'writePlan'), false);
});

const SRI = (file) => `sha512-${file}`;

test('runPublishDir skips a published version only when the registry integrity matches the tarball', () => {
  const { deps, calls } = pubFakes({ published: (name) => name === '@mik3dev/auth-crypto', sri: SRI, integrity: (name) => SRI(`${name.replace('@mik3dev/', '')}.tgz`) });
  assert.equal(runPublishDir(deps), 0);
  assert.deepEqual(calls.map(([, f]) => f), ['auth-password.tgz', 'auth-envelope.tgz', 'nestjs-auth.tgz']);
});

test('runPublishDir fails when a published version has other contents, and publishes nothing', () => {
  const { deps, calls, logs } = pubFakes({ published: (name) => name === '@mik3dev/auth-crypto', sri: SRI, integrity: () => 'sha512-other' });
  assert.equal(runPublishDir(deps), 1);
  assert.deepEqual(calls, []);
  assert.ok(logs.some((l) => /different contents/.test(l)), logs.join('\n'));
});

test('runPublishDir fails when the integrity read fails', () => {
  const { deps, calls } = pubFakes({
    published: (name) => name === '@mik3dev/auth-crypto',
    sri: SRI,
    integrity: () => {
      throw new Error('npm view failed');
    },
  });
  assert.equal(runPublishDir(deps), 1);
  assert.deepEqual(calls, []);
});

test('runPublishDir fails when a version that landed after a publish error has other contents', () => {
  const fresh = [];
  const { deps, logs } = pubFakes({
    published: (name, _v, preferOnline) => name === '@mik3dev/auth-password' && preferOnline === true,
    publish: (file) => {
      if (file === 'auth-password.tgz') throw new Error('E403');
    },
    sri: SRI,
    integrity: (_n, _v, preferOnline) => {
      fresh.push(preferOnline === true);
      return 'sha512-other';
    },
  });
  assert.equal(runPublishDir(deps), 1);
  assert.deepEqual(fresh, [true]);
  assert.ok(logs.some((l) => /different contents/.test(l)), logs.join('\n'));
});
