// Runs the tag job's shell step of .github/workflows/publish.yml with a stub `gh` first on PATH, against a
// fixture checkout. No network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const SHA = 'a'.repeat(40);
const OTHER = 'b'.repeat(40);
const TAG_OBJ = 'c'.repeat(40);
const VERSION = '1.0.0-alpha.1';

/** The `run: |` body of the tag job, dedented. */
function tagScript() {
  const lines = readFileSync(join(HERE, '..', '.github', 'workflows', 'publish.yml'), 'utf8').split('\n');
  const job = lines.findIndex((l) => /^ {2}tag:\s*$/.test(l));
  const start = lines.findIndex((l, i) => i > job && /^ {6}- run: \|\s*$/.test(l));
  const body = [];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() !== '' && !l.startsWith('          ')) break;
    body.push(l.slice(10));
  }
  return body.join('\n');
}

/**
 * Stub gh: appends each call to GH_LOG. `api .../git/ref/tags/<t>` answers GH_REF ("<type> <sha>", or 404 when
 * unset), `api .../git/tags/<sha>` answers GH_TAG_OBJ ("<type> <sha>"), `release view` exits GH_RELEASE (0 = exists).
 */
const GH_STUB = `#!/usr/bin/env node
const fs = require('node:fs');
const a = process.argv.slice(2);
fs.appendFileSync(process.env.GH_LOG, JSON.stringify(a) + '\\n');
if (a[0] === 'api' && /\\/git\\/ref\\/tags\\//.test(a[1])) {
  if (!process.env.GH_REF) { process.stderr.write('gh: Not Found (HTTP 404)\\n'); process.exit(1); }
  process.stdout.write(process.env.GH_REF + '\\n'); process.exit(0);
}
if (a[0] === 'api' && /\\/git\\/tags\\//.test(a[1])) { process.stdout.write(process.env.GH_TAG_OBJ + '\\n'); process.exit(0); }
if (a[0] === 'release' && a[1] === 'view') process.exit(Number(process.env.GH_RELEASE ?? 1));
if (a[0] === 'release' && a[1] === 'create') process.exit(0);
process.exit(9);
`;

function fixture(version) {
  const root = mkdtempSync(join(tmpdir(), 'publish-tag-'));
  mkdirSync(join(root, 'scripts'));
  copyFileSync(join(HERE, 'release-notes.mjs'), join(root, 'scripts', 'release-notes.mjs'));
  for (const d of ['auth-crypto', 'auth-password', 'auth-envelope', 'nestjs-auth']) {
    mkdirSync(join(root, 'packages', d), { recursive: true });
    writeFileSync(join(root, 'packages', d, 'package.json'), JSON.stringify({ name: `@mik3dev/${d}`, version }));
    writeFileSync(join(root, 'packages', d, 'CHANGELOG.md'), `# @mik3dev/${d}\n\n## ${version}\n\n### Patch Changes\n\n- x\n`);
  }
  const bin = join(root, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'gh'), GH_STUB);
  chmodSync(join(bin, 'gh'), 0o755);
  writeFileSync(join(root, 'step.sh'), tagScript());
  return root;
}

function runStep(env, version = VERSION) {
  const root = fixture(version);
  try {
    const r = spawnSync('bash', [join(root, 'step.sh')], {
      cwd: root,
      encoding: 'utf8',
      env: {
        PATH: `${join(root, 'bin')}:${process.env.PATH}`,
        GH_LOG: join(root, 'gh.log'),
        GITHUB_REPOSITORY: 'owner/repo',
        GITHUB_SHA: SHA,
        RUNNER_TEMP: root,
        ...env,
      },
    });
    let calls = [];
    try {
      calls = readFileSync(join(root, 'gh.log'), 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    } catch {
      calls = [];
    }
    return { status: r.status, out: `${r.stdout}${r.stderr}`, created: calls.filter((c) => c[0] === 'release' && c[1] === 'create') };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('tag step: no tag yet creates the prerelease at GITHUB_SHA', () => {
  const r = runStep({});
  assert.equal(r.status, 0, r.out);
  assert.equal(r.created.length, 1);
  assert.deepEqual(r.created[0].slice(0, 5), ['release', 'create', `v${VERSION}`, '--target', SHA]);
  assert.ok(r.created[0].includes('--prerelease'));
});

test('tag step: a stable version is a normal release, not a prerelease', () => {
  const r = runStep({}, '1.0.0');
  assert.equal(r.status, 0, r.out);
  assert.deepEqual(r.created[0].slice(0, 5), ['release', 'create', 'v1.0.0', '--target', SHA]);
  assert.ok(!r.created[0].includes('--prerelease'));
});

test('tag step: a tag at GITHUB_SHA with its release skips', () => {
  const r = runStep({ GH_REF: `commit ${SHA}`, GH_RELEASE: '0' });
  assert.equal(r.status, 0, r.out);
  assert.equal(r.created.length, 0);
});

test('tag step: an annotated tag is dereferenced to its commit', () => {
  const r = runStep({ GH_REF: `tag ${TAG_OBJ}`, GH_TAG_OBJ: `commit ${SHA}`, GH_RELEASE: '0' });
  assert.equal(r.status, 0, r.out);
  assert.equal(r.created.length, 0);
});

test('tag step: a tag at GITHUB_SHA without a release creates the release', () => {
  const r = runStep({ GH_REF: `commit ${SHA}`, GH_RELEASE: '1' });
  assert.equal(r.status, 0, r.out);
  assert.equal(r.created.length, 1);
});

test('tag step: a tag pointing elsewhere fails and creates nothing', () => {
  for (const env of [{ GH_REF: `commit ${OTHER}`, GH_RELEASE: '0' }, { GH_REF: `tag ${TAG_OBJ}`, GH_TAG_OBJ: `commit ${OTHER}` }, { GH_REF: `tag ${TAG_OBJ}`, GH_TAG_OBJ: `tag ${SHA}` }]) {
    const r = runStep(env);
    assert.equal(r.status, 1, JSON.stringify(env));
    assert.match(r.out, /does not point at/);
    assert.equal(r.created.length, 0);
  }
});
