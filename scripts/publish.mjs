#!/usr/bin/env node
// Release steps of .github/workflows/publish.yml (npm trusted publishing, OIDC). Node builtins only.
// Usage:
//   node scripts/publish.mjs --dry-run              plan only: guards + versions, no network, nothing packed
//   node scripts/publish.mjs --pack-only <outdir>   gate job (no id-token): guards, pnpm pack x4, check the
//                                                   packed manifests, write <outdir>/release-plan.json
//   node scripts/publish.mjs --publish-dir <dir>    publish job (id-token, GitHub Actions only): verify the plan
//                                                   and tarball hashes, `npm publish` each unpublished tarball
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findWorkspaceRanges, tarballManifest } from './check-pack.mjs';

/** Dependency order of the fixed group: each package is published after the ones it depends on. */
export const PUBLISH_ORDER = ['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth'];

const PKG_DIRS = {
  '@mik3dev/auth-crypto': 'packages/auth-crypto',
  '@mik3dev/auth-password': 'packages/auth-password',
  '@mik3dev/auth-envelope': 'packages/auth-envelope',
  '@mik3dev/nestjs-auth': 'packages/nestjs-auth',
};
const ALPHA_LINE = /^1\.0\.0-alpha\.\d+$/;
/** Leaving pre mode (1.0.0) needs a different dist-tag: change it here then (docs/RELEASING.md). */
const DIST_TAG = 'alpha';
const NPM_FLOOR = [11, 5, 1];
const PLAN_FILE = 'release-plan.json';
const TARBALL_NAME = /^[A-Za-z0-9._-]+\.tgz$/;

/** Changeset files not yet consumed by `changeset version` (consumed pre-mode ones live in `.changeset/pre/`). */
export function pendingChangesets(files) {
  return files.filter((f) => /^\.changeset\/[^/]+\.md$/.test(f) && f !== '.changeset/README.md');
}

/**
 * The packages to publish, in `PUBLISH_ORDER`, without those whose version is already on the registry.
 * Throws unless `pkgs` is exactly the fixed group at one version (and, in pre mode, `1.0.0-alpha.N`).
 */
export function planPublish(pkgs, published, { preMode = true } = {}) {
  const byName = new Map(pkgs.map((p) => [p.name, p]));
  if (byName.size !== pkgs.length || pkgs.length !== PUBLISH_ORDER.length || !PUBLISH_ORDER.every((n) => byName.has(n))) {
    throw new Error(`packages must be exactly the fixed group: ${PUBLISH_ORDER.join(', ')}`);
  }
  const versions = new Set(pkgs.map((p) => p.version));
  if (versions.size !== 1) throw new Error('versions differ in the fixed group');
  const [version] = versions;
  if (preMode && !ALPHA_LINE.test(version)) throw new Error(`version is not 1.0.0-alpha.N: ${version}`);
  return PUBLISH_ORDER.map((name) => ({ name, version })).filter((p) => !published(p.name, p.version));
}

/**
 * The guards every mode runs: no pending changeset, `.changeset/pre.json` in pre mode (fails closed:
 * leaving pre mode is not supported yet), the fixed-group version rules. Returns the full plan.
 */
export function releaseGuard({ changesetFiles, preState, pkgs }) {
  const pending = pendingChangesets(changesetFiles);
  if (pending.length > 0) throw new Error(`pending changesets (merge the Version Packages PR first): ${pending.join(', ')}`);
  if (preState === null || preState === undefined) throw new Error('.changeset/pre.json is missing: leaving pre mode is not supported yet');
  if (preState.mode !== 'pre') throw new Error('changesets is not in pre mode: leaving pre mode is not supported yet');
  return planPublish(pkgs, () => false, { preMode: true });
}

/** Reads an `npm view <name>@<version> version` result: true = published, false = not (404 / empty), else throws. */
export function parseViewResult({ status, stdout, stderr }, version) {
  const out = String(stdout ?? '').trim();
  if (status === 0 && out === version) return true;
  if (status === 0 && out === '') return false;
  if (status !== 0 && /\bE404\b/.test(String(stderr ?? ''))) return false;
  throw new Error('npm view failed');
}

/** `npm publish` arguments for one tarball (trusted publishing does the OIDC exchange). */
export function publishArgs(tarball) {
  return ['publish', tarball, '--provenance', '--access', 'public', '--tag', DIST_TAG];
}

/** True when an `npm --version` output is at least 11.5.1 (npm's trusted publishing floor). */
export function npmVersionOk(output) {
  const m = String(output).trim().match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const v = m.slice(1).map(Number);
  for (let i = 0; i < 3; i++) if (v[i] !== NPM_FLOOR[i]) return v[i] > NPM_FLOOR[i];
  return true;
}

/** `{ mode }` for exactly one of --dry-run, --pack-only <dir>, --publish-dir <dir>; null otherwise. */
export function parseArgs(args) {
  if (args.length === 1 && args[0] === '--dry-run') return { mode: 'dry-run' };
  if (args.length === 2 && ['--pack-only', '--publish-dir'].includes(args[0]) && !args[1].startsWith('--')) {
    return { mode: args[0].slice(2), dir: args[1] };
  }
  return null;
}

/** Plan only: guards and versions. No network (the published check is skipped), nothing packed or published. */
export function runDryRun({ changesetFiles, preState, pkgs, log }) {
  try {
    const plan = releaseGuard({ changesetFiles, preState, pkgs });
    log('release: dry run, published check skipped (no network); nothing is packed or published');
    for (const p of plan) log(`release: would publish ${p.name}@${p.version} --tag ${DIST_TAG}`);
    return 0;
  } catch (err) {
    log(`release: ${err.message}`);
    return 1;
  }
}

/**
 * Gate job: packs the four in order and checks each packed manifest (name, version, no `workspace:` range),
 * then writes the plan with each tarball's sha256. deps: pack(name) -> file in outdir, manifestOf(file), hash(file), writePlan(plan).
 */
export function runPackOnly({ changesetFiles, preState, pkgs, pack, manifestOf, hash, writePlan, log }) {
  try {
    const plan = releaseGuard({ changesetFiles, preState, pkgs }).map((p) => {
      const file = pack(p.name);
      const manifest = manifestOf(file);
      if (manifest?.name !== p.name || manifest?.version !== p.version) throw new Error(`packed manifest does not match ${p.name}@${p.version}`);
      const ws = findWorkspaceRanges(manifest);
      if (ws.length > 0) throw new Error(`${p.name}: packed manifest still has workspace: ranges for: ${ws.join(', ')}`);
      log(`release: packed ${p.name}@${p.version}`);
      return { ...p, file, sha256: hash(file) };
    });
    writePlan(plan);
    return 0;
  } catch (err) {
    log(`release: ${err.message}`);
    return 1;
  }
}

/** Throws unless the downloaded plan is the guarded plan, in order, with safe file names and matching hashes. */
function verifyPlan(plan, expected, hash) {
  if (!Array.isArray(plan) || plan.length !== expected.length) throw new Error('release plan does not match the checkout');
  plan.forEach((p, i) => {
    if (p?.name !== expected[i].name || p?.version !== expected[i].version) throw new Error('release plan does not match the checkout');
    if (typeof p.file !== 'string' || !TARBALL_NAME.test(p.file)) throw new Error('release plan has an invalid tarball name');
    if (hash(p.file) !== p.sha256) throw new Error(`tarball hash mismatch for ${p.name}`);
  });
}

/**
 * Publish job: GitHub Actions only, npm >= 11.5.1, guards, plan + hashes verified, then `npm publish` each
 * tarball not yet on the registry, in order, stopping on the first failure.
 * deps: env, npmrc (a project .npmrc exists), npmVersion, plan, hash(file), published(name, version, preferOnline?), publish(file).
 */
export function runPublishDir({ env, npmrc, npmVersion, changesetFiles, preState, pkgs, plan, hash, published, publish, log }) {
  if (env.GITHUB_ACTIONS !== 'true') {
    log('release: publishes only from the publish.yml workflow (use --dry-run locally)');
    return 1;
  }
  if (npmrc) {
    log('release: refusing a project .npmrc (it could redirect the registry or carry credentials)');
    return 1;
  }
  if (!npmVersionOk(npmVersion)) {
    log('release: npm >= 11.5.1 is required for trusted publishing');
    return 1;
  }
  let todo;
  try {
    verifyPlan(plan, releaseGuard({ changesetFiles, preState, pkgs }), hash);
    todo = plan.filter((p) => !published(p.name, p.version));
  } catch (err) {
    log(`release: ${err.message}`);
    return 1;
  }
  if (todo.length === 0) log('release: every package is already published');
  for (const p of todo) {
    try {
      publish(p.file);
      log(`release: published ${p.name}@${p.version}`);
    } catch (err) {
      if (landedAnyway(p, published)) {
        log(`release: ${p.name}@${p.version} is already published (fresh registry read after a publish error), continuing`);
        continue;
      }
      log(`release: failed to publish ${p.name}@${p.version}: ${err.message}; stopping (a re-run skips what is published)`);
      return 1;
    }
  }
  return 0;
}

/**
 * After a publish error: true when a fresh (`--prefer-online`) registry read shows the version, e.g. the
 * publish landed server-side but the client failed, or E403 / EPUBLISHCONFLICT on a stale read. A failing read is false.
 */
function landedAnyway(p, published) {
  try {
    return published(p.name, p.version, true) === true;
  } catch {
    return false;
  }
}

/** True when `<root>/.npmrc` exists in any form (lstat: a dangling symlink counts). */
export function projectNpmrc(root) {
  try {
    lstatSync(join(root, '.npmrc'));
    return true;
  } catch (err) {
    if (err?.code === 'ENOENT') return false;
    throw err;
  }
}

function sha256(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function isPublished(name, version, preferOnline = false) {
  const args = ['view', `${name}@${version}`, 'version', ...(preferOnline ? ['--prefer-online'] : [])];
  const r = spawnSync('npm', args, { encoding: 'utf8' });
  return parseViewResult(r, version);
}

function packInto(root, outdir) {
  return (name) => {
    const tmp = mkdtempSync(join(tmpdir(), 'release-'));
    try {
      execFileSync('pnpm', ['pack', '--pack-destination', tmp], { cwd: join(root, PKG_DIRS[name]), stdio: 'inherit' });
      const tgz = readdirSync(tmp).filter((f) => f.endsWith('.tgz'));
      if (tgz.length !== 1 || !TARBALL_NAME.test(tgz[0])) throw new Error('pnpm pack must produce one tarball');
      copyFileSync(join(tmp, tgz[0]), join(outdir, tgz[0]));
      return tgz[0];
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  };
}

function readRepo(root) {
  const preFile = join(root, '.changeset', 'pre.json');
  return {
    changesetFiles: readdirSync(join(root, '.changeset')).map((f) => `.changeset/${f}`),
    preState: existsSync(preFile) ? JSON.parse(readFileSync(preFile, 'utf8')) : null,
    pkgs: Object.values(PKG_DIRS).map((dir) => {
      const { name, version } = JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8'));
      return { name, version };
    }),
  };
}

function main(argv) {
  const args = parseArgs(argv.slice(2));
  if (!args) {
    console.error('usage: publish.mjs --dry-run | --pack-only <outdir> | --publish-dir <dir>');
    return 2;
  }
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const log = (m) => console.log(m);
  const repo = readRepo(root);
  if (args.mode === 'dry-run') return runDryRun({ ...repo, log });
  if (args.mode === 'pack-only') {
    mkdirSync(args.dir, { recursive: true });
    if (readdirSync(args.dir).length > 0) {
      log('release: --pack-only needs an empty output directory');
      return 1;
    }
    return runPackOnly({
      ...repo,
      pack: packInto(root, args.dir),
      manifestOf: (file) => tarballManifest(join(args.dir, file)),
      hash: (file) => sha256(join(args.dir, file)),
      writePlan: (plan) => writeFileSync(join(args.dir, PLAN_FILE), `${JSON.stringify(plan, null, 2)}\n`),
      log,
    });
  }
  const planPath = join(args.dir, PLAN_FILE);
  let plan;
  try {
    plan = JSON.parse(readFileSync(planPath, 'utf8'));
  } catch {
    log(`release: cannot read ${basename(planPath)} in the publish directory`);
    return 1;
  }
  const npm = spawnSync('npm', ['--version'], { encoding: 'utf8' });
  return runPublishDir({
    ...repo,
    env: process.env,
    npmrc: projectNpmrc(root),
    npmVersion: npm.status === 0 ? npm.stdout : '',
    plan,
    hash: (file) => sha256(join(args.dir, file)),
    published: isPublished,
    publish: (file) => execFileSync('npm', publishArgs(join(args.dir, file)), { stdio: 'inherit' }),
    log,
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv));
