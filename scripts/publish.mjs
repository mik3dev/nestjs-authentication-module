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
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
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
const STABLE_LINE = /^[1-9]\d*\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
/** Stable versions, and the alphas of 1.0.0: OIDC trusted publishing cannot run `npm dist-tag` to move it later. */
// ponytail: a prerelease after 1.0.0 (1.1.0-alpha.0) must not take `latest` from a stable version, so ALPHA_LINE
// refuses it; to publish one, widen ALPHA_LINE and give it its own dist-tag (docs/RELEASING.md section 8).
const DIST_TAG = 'latest';
const NPM_FLOOR = [11, 5, 1];
const PLAN_FILE = 'release-plan.json';
const TARBALL_NAME = /^[A-Za-z0-9._-]+\.tgz$/;
const REGISTRY = 'https://registry.npmjs.org/';
/** npm reads the default and the scope registry from these; both are pinned on the command line too. */
const REGISTRY_ARGS = [`--registry=${REGISTRY}`, `--@mik3dev:registry=${REGISTRY}`, '--ignore-scripts'];
const RELEASE_LINE = /^(["']?)(@?[A-Za-z0-9][\w.-]*(?:\/[\w.-]+)?)\1\s*:\s*(?:major|minor|patch)\s*$/;
const PUBLISH_CONFIG_KEYS = new Set(['access', 'provenance']);
const LIFECYCLE_SCRIPTS = ['prepublish', 'prepublishOnly', 'publish', 'postpublish'];

/**
 * The number of releases in a changeset's front matter (0 for an empty changeset, `---` then `---`), or null
 * when the text is not a strict `---` block of `"<package>": major|minor|patch` lines (malformed = pending).
 */
export function changesetReleaseCount(text) {
  if (typeof text !== 'string') return null;
  const lines = text.split(/\r?\n/);
  if (lines[0] !== '---') return null;
  const end = lines.indexOf('---', 1);
  if (end === -1) return null;
  const body = lines.slice(1, end).filter((l) => l.trim() !== '');
  return body.every((l) => RELEASE_LINE.test(l)) ? body.length : null;
}

/**
 * Changeset files not yet consumed by `changeset version` (consumed pre-mode ones live in `.changeset/pre/`),
 * without the empty ones (no release in the front matter: `changeset version` and the action ignore them).
 * Without `read`, or when reading or parsing fails, a changeset counts as pending (fail closed).
 */
export function pendingChangesets(files, read) {
  return files.filter((f) => {
    if (!/^\.changeset\/[^/]+\.md$/.test(f) || f === '.changeset/README.md') return false;
    if (!read) return true;
    try {
      return changesetReleaseCount(read(f)) !== 0;
    } catch {
      return true;
    }
  });
}

/** Null when no `npm_config_*registry` env var points anywhere but the npm registry, else the problem. */
export function registryEnvProblem(env) {
  const bad = Object.entries(env).find(
    ([k, v]) => /^npm_config_.*registry$/i.test(k) && String(v).replace(/\/?$/, '/') !== REGISTRY,
  );
  return bad ? 'refusing a registry override in the environment (npm_config_*registry)' : null;
}

/** Null when a packed manifest's publishConfig is only `access: public` + `provenance: true` and no publish lifecycle script runs; else the problem. */
export function checkPublishConfig(manifest) {
  const pc = manifest?.publishConfig;
  if (pc === null || typeof pc !== 'object' || Array.isArray(pc)) return 'publishConfig with provenance: true is required';
  if (Object.keys(pc).some((k) => !PUBLISH_CONFIG_KEYS.has(k))) return 'publishConfig may only hold access and provenance';
  if (pc.provenance !== true) return 'publishConfig.provenance must be true';
  if ('access' in pc && pc.access !== 'public') return 'publishConfig.access must be public';
  const scripts = manifest.scripts ?? {};
  if (LIFECYCLE_SCRIPTS.some((s) => Object.hasOwn(scripts, s))) return 'packed manifest has a publish lifecycle script';
  return null;
}

/**
 * The packages to publish, in `PUBLISH_ORDER`, without those whose version is already on the registry.
 * Throws unless `pkgs` is exactly the fixed group at one version: `1.0.0-alpha.N` in pre mode, else a stable `X.Y.Z`.
 */
export function planPublish(pkgs, published, { preMode = true } = {}) {
  const byName = new Map(pkgs.map((p) => [p.name, p]));
  if (byName.size !== pkgs.length || pkgs.length !== PUBLISH_ORDER.length || !PUBLISH_ORDER.every((n) => byName.has(n))) {
    throw new Error(`packages must be exactly the fixed group: ${PUBLISH_ORDER.join(', ')}`);
  }
  const versions = new Set(pkgs.map((p) => p.version));
  if (versions.size !== 1) throw new Error('versions differ in the fixed group');
  const [version] = versions;
  const [line, label] = preMode ? [ALPHA_LINE, '1.0.0-alpha.N'] : [STABLE_LINE, 'a stable X.Y.Z'];
  if (!line.test(version)) throw new Error(`version is not ${label}: ${version}`);
  return PUBLISH_ORDER.map((name) => ({ name, version })).filter((p) => !published(p.name, p.version));
}

/**
 * The guards every mode runs: no pending changeset, and the fixed-group version rules for the pre state. `preState`
 * is `.changeset/pre.json`, or null when the file does not exist: `changeset version` deletes it when it leaves pre
 * mode, so no file = the stable line. Any other state (after `changeset pre exit`) fails. Returns the full plan.
 */
export function releaseGuard({ changesetFiles, readChangeset, preState, pkgs }) {
  const pending = pendingChangesets(changesetFiles, readChangeset);
  if (pending.length > 0) throw new Error(`pending changesets (merge the Version Packages PR first): ${pending.join(', ')}`);
  const preMode = preState !== null;
  if (preMode && preState?.mode !== 'pre') throw new Error('.changeset/pre.json is not in pre mode: merge the Version Packages PR first');
  return planPublish(pkgs, () => false, { preMode });
}

/** Reads an `npm view <name>@<version> version` result: true = published, false = not (404 / empty), else throws. */
export function parseViewResult({ status, stdout, stderr }, version) {
  const out = String(stdout ?? '').trim();
  if (status === 0 && out === version) return true;
  if (status === 0 && out === '') return false;
  if (status !== 0 && /\bE404\b/.test(String(stderr ?? ''))) return false;
  throw new Error('npm view failed');
}

/** `npm publish` arguments for one tarball (trusted publishing does the OIDC exchange), registry pinned, no scripts. */
export function publishArgs(tarball) {
  return ['publish', tarball, '--provenance', '--access', 'public', '--tag', DIST_TAG, ...REGISTRY_ARGS];
}

/** `npm view <name>@<version> <field>` arguments, registry pinned; `--prefer-online` for the fresh recheck. */
export function viewArgs(name, version, field, preferOnline = false) {
  return ['view', `${name}@${version}`, field, ...REGISTRY_ARGS, ...(preferOnline ? ['--prefer-online'] : [])];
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
export function runDryRun({ changesetFiles, readChangeset, preState, pkgs, log }) {
  try {
    const plan = releaseGuard({ changesetFiles, readChangeset, preState, pkgs });
    log('release: dry run, published check skipped (no network); nothing is packed or published');
    for (const p of plan) log(`release: would publish ${p.name}@${p.version} --tag ${DIST_TAG}`);
    return 0;
  } catch (err) {
    log(`release: ${err.message}`);
    return 1;
  }
}

/** Throws unless a packed manifest is the package (name, version), has no `workspace:` range and a safe publishConfig. */
function checkPacked(p, manifest) {
  if (manifest?.name !== p.name || manifest?.version !== p.version) throw new Error(`packed manifest does not match ${p.name}@${p.version}`);
  const ws = findWorkspaceRanges(manifest);
  if (ws.length > 0) throw new Error(`${p.name}: packed manifest still has workspace: ranges for: ${ws.join(', ')}`);
  const problem = checkPublishConfig(manifest);
  if (problem) throw new Error(`${p.name}: ${problem}`);
}

/**
 * Gate job: packs the four in order and checks each packed manifest (name, version, no `workspace:` range,
 * publishConfig only access + provenance: true), then writes the plan with each tarball's sha256.
 * deps: pack(name) -> file in outdir, manifestOf(file), hash(file), writePlan(plan).
 */
export function runPackOnly({ changesetFiles, readChangeset, preState, pkgs, pack, manifestOf, hash, writePlan, log }) {
  try {
    const plan = releaseGuard({ changesetFiles, readChangeset, preState, pkgs }).map((p) => {
      const file = pack(p.name);
      checkPacked(p, manifestOf(file));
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

/** The refusal message of the publish job's preconditions, or null. */
function publishPreflight({ env, npmrc, npmVersion }) {
  if (env.GITHUB_ACTIONS !== 'true') return 'release: publishes only from the publish.yml workflow (use --dry-run locally)';
  if (npmrc) return 'release: refusing a project .npmrc (it could redirect the registry or carry credentials)';
  const registry = registryEnvProblem(env);
  if (registry) return `release: ${registry}`;
  if (!npmVersionOk(npmVersion)) return 'release: npm >= 11.5.1 is required for trusted publishing';
  return null;
}

/** Throws unless the registry's `dist.integrity` of a version already on npm is this tarball's sha512. */
function assertSameBytes(p, integrity, sri, preferOnline = false) {
  if (integrity(p.name, p.version, preferOnline) !== sri(p.file)) {
    throw new Error(`${p.name}@${p.version} is on npm with different contents than this run's tarball`);
  }
}

/**
 * Publish job: GitHub Actions only, no project .npmrc, no registry override, npm >= 11.5.1, guards, plan + hashes
 * verified. A version already on npm is skipped only when its registry integrity is this tarball's (else it fails
 * before publishing anything); the rest is `npm publish`ed in order, stopping on the first failure.
 * deps: env, npmrc, npmVersion, plan, hash(file), published(name, version, preferOnline?),
 * integrity(name, version, preferOnline?) -> `sha512-...`, sri(file) -> `sha512-...`, publish(file).
 */
export function runPublishDir({ changesetFiles, readChangeset, preState, pkgs, plan, hash, published, integrity, sri, publish, log, ...pre }) {
  const refusal = publishPreflight(pre);
  if (refusal) {
    log(refusal);
    return 1;
  }
  let todo;
  try {
    verifyPlan(plan, releaseGuard({ changesetFiles, readChangeset, preState, pkgs }), hash);
    todo = plan.filter((p) => {
      if (!published(p.name, p.version)) return true;
      assertSameBytes(p, integrity, sri);
      return false;
    });
  } catch (err) {
    log(`release: ${err.message}`);
    return 1;
  }
  if (todo.length === 0) log('release: every package is already published');
  for (const p of todo) {
    const failure = publishOne(p, { published, integrity, sri, publish, log });
    if (failure) {
      log(failure);
      return 1;
    }
  }
  return 0;
}

/**
 * Publishes one tarball; null on success. After a publish error, a fresh (`--prefer-online`) registry read that
 * shows the version with this tarball's integrity counts as published (it landed server-side but the client
 * failed, or E403 / EPUBLISHCONFLICT on a stale read); other bytes there, or a failing read, is a failure.
 */
function publishOne(p, { published, integrity, sri, publish, log }) {
  try {
    publish(p.file);
    log(`release: published ${p.name}@${p.version}`);
    return null;
  } catch (err) {
    let landed;
    try {
      landed = published(p.name, p.version, true) === true;
    } catch {
      landed = false;
    }
    if (!landed) return `release: failed to publish ${p.name}@${p.version}: ${err.message}; stopping (a re-run skips what is published)`;
    try {
      assertSameBytes(p, integrity, sri, true);
    } catch (mismatch) {
      return `release: ${mismatch.message}`;
    }
    log(`release: ${p.name}@${p.version} is already published (fresh registry read after a publish error), continuing`);
    return null;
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

/** The npm SRI of a file (`sha512-<base64>`), as `dist.integrity` reports it. */
function sha512Sri(path) {
  return `sha512-${createHash('sha512').update(readFileSync(path)).digest('base64')}`;
}

function isPublished(name, version, preferOnline = false) {
  return parseViewResult(spawnSync('npm', viewArgs(name, version, 'version', preferOnline), { encoding: 'utf8' }), version);
}

function registryIntegrity(name, version, preferOnline = false) {
  const r = spawnSync('npm', viewArgs(name, version, 'dist.integrity', preferOnline), { encoding: 'utf8' });
  const out = String(r.stdout ?? '').trim();
  if (r.status !== 0 || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(out)) throw new Error('npm view failed');
  return out;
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
    readChangeset: (file) => readFileSync(join(root, file), 'utf8'),
    // null means "no file" to releaseGuard, so a file that holds `null` must not read as one.
    preState: existsSync(preFile) ? (JSON.parse(readFileSync(preFile, 'utf8')) ?? undefined) : null,
    pkgs: Object.values(PKG_DIRS).map((dir) => {
      const { name, version } = JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8'));
      return { name, version };
    }),
  };
}

/** Gate job wiring: an empty (created if missing) output directory, then runPackOnly. */
function mainPackOnly(root, dir, repo, log) {
  try {
    mkdirSync(dir, { recursive: true });
    if (readdirSync(dir).length > 0) {
      log('release: --pack-only needs an empty output directory');
      return 1;
    }
  } catch {
    log('release: cannot create the output directory');
    return 1;
  }
  return runPackOnly({
    ...repo,
    pack: packInto(root, dir),
    manifestOf: (file) => tarballManifest(join(dir, file)),
    hash: (file) => sha256(join(dir, file)),
    writePlan: (plan) => writeFileSync(join(dir, PLAN_FILE), `${JSON.stringify(plan, null, 2)}\n`),
    log,
  });
}

/** Publish job wiring: the downloaded plan, the real npm, then runPublishDir. */
function mainPublishDir(root, dir, repo, log) {
  let plan;
  try {
    plan = JSON.parse(readFileSync(join(dir, PLAN_FILE), 'utf8'));
  } catch {
    log(`release: cannot read ${PLAN_FILE} in the publish directory`);
    return 1;
  }
  const npm = spawnSync('npm', ['--version'], { encoding: 'utf8' });
  return runPublishDir({
    ...repo,
    env: process.env,
    npmrc: projectNpmrc(root),
    npmVersion: npm.status === 0 ? npm.stdout : '',
    plan,
    hash: (file) => sha256(join(dir, file)),
    sri: (file) => sha512Sri(join(dir, file)),
    published: isPublished,
    integrity: registryIntegrity,
    publish: (file) => execFileSync('npm', publishArgs(join(dir, file)), { stdio: 'inherit' }),
    log,
  });
}

function main(argv) {
  const args = parseArgs(argv.slice(2));
  if (!args) {
    console.error('usage: publish.mjs --dry-run | --pack-only <outdir> | --publish-dir <dir>');
    return 2;
  }
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const log = (m) => console.log(m);
  let repo;
  try {
    repo = readRepo(root);
  } catch {
    log('release: cannot read the repository state');
    return 1;
  }
  try {
    if (args.mode === 'dry-run') return runDryRun({ ...repo, log });
    if (args.mode === 'pack-only') return mainPackOnly(root, args.dir, repo, log);
    return mainPublishDir(root, args.dir, repo, log);
  } catch {
    // Every expected failure is logged above; this keeps an unexpected one to one line, no stack.
    log('release: unexpected failure');
    return 1;
  }
}

/** True when this file is the entry script (symlinked paths, e.g. a macOS tmpdir, compared by realpath). */
function isEntry() {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntry()) process.exit(main(process.argv));
