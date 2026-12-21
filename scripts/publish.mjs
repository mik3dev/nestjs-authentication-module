#!/usr/bin/env node
// Publishes the four packages of the fixed group to npm, in dependency order, through npm trusted
// publishing (OIDC). Runs only from .github/workflows/publish.yml (`pnpm release`); locally use --dry-run.
// Usage: node scripts/publish.mjs [--dry-run]
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Dependency order of the fixed group: each package is published after the ones it depends on. */
export const PUBLISH_ORDER = ['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth'];

const PKG_DIRS = {
  '@mik3dev/auth-crypto': 'packages/auth-crypto',
  '@mik3dev/auth-password': 'packages/auth-password',
  '@mik3dev/auth-envelope': 'packages/auth-envelope',
  '@mik3dev/nestjs-auth': 'packages/nestjs-auth',
};
const ALPHA_LINE = /^1\.0\.0-alpha\.\d+$/;
const DIST_TAG = 'alpha';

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

/** Reads an `npm view <name>@<version> version` result: true = published, false = not (404 / empty), else throws. */
export function parseViewResult({ status, stdout, stderr }, version) {
  const out = String(stdout ?? '').trim();
  if (status === 0 && out === version) return true;
  if (status === 0 && out === '') return false;
  if (status !== 0 && /\bE404\b/.test(String(stderr ?? ''))) return false;
  throw new Error('npm view failed');
}

/** `pnpm publish` arguments for one packed tarball (trusted publishing does the OIDC exchange). */
export function publishArgs(tarball) {
  return ['publish', tarball, '--access', 'public', '--tag', DIST_TAG, '--provenance', '--no-git-checks'];
}

/**
 * The release flow with every side effect injected. Returns the exit code.
 * deps: { dryRun, env, changesetFiles, preMode, pkgs, published(name, version), pack(name) -> tarball, publish(tarball), log }
 */
export function runRelease({ dryRun, env, changesetFiles, preMode, pkgs, published, pack, publish, log }) {
  const pending = pendingChangesets(changesetFiles);
  if (pending.length > 0) {
    log(`release: pending changesets (merge the Version Packages PR first): ${pending.join(', ')}`);
    return 1;
  }
  if (!dryRun && env.GITHUB_ACTIONS !== 'true') {
    log('release: publishes only from the publish.yml workflow (use --dry-run locally)');
    return 1;
  }
  let plan;
  try {
    plan = planPublish(pkgs, dryRun ? () => false : published, { preMode });
  } catch (err) {
    log(`release: ${err.message}`);
    return 1;
  }
  if (dryRun) {
    log('release: dry run, published check skipped (no network); nothing is packed or published');
    for (const p of plan) log(`release: would publish ${p.name}@${p.version} --tag ${DIST_TAG}`);
    return 0;
  }
  if (plan.length === 0) log('release: every package is already published');
  for (const p of plan) {
    try {
      publish(pack(p.name));
      log(`release: published ${p.name}@${p.version}`);
    } catch (err) {
      log(`release: failed to publish ${p.name}@${p.version}: ${err.message}; stopping (a re-run skips what is published)`);
      return 1;
    }
  }
  return 0;
}

function isPublished(name, version) {
  const r = spawnSync('npm', ['view', `${name}@${version}`, 'version'], { encoding: 'utf8' });
  return parseViewResult(r, version);
}

function packer(root) {
  return (name) => {
    const out = mkdtempSync(join(tmpdir(), 'release-'));
    execFileSync('pnpm', ['pack', '--pack-destination', out], { cwd: join(root, PKG_DIRS[name]), stdio: 'inherit' });
    const tgz = readdirSync(out).filter((f) => f.endsWith('.tgz'));
    if (tgz.length !== 1) throw new Error('pnpm pack must produce one tarball');
    return join(out, tgz[0]);
  };
}

function publisher(root) {
  return (tarball) => {
    try {
      execFileSync('pnpm', publishArgs(tarball), { cwd: root, stdio: 'inherit' });
    } finally {
      rmSync(dirname(tarball), { recursive: true, force: true });
    }
  };
}

function main(argv) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const unknown = argv.slice(2).filter((a) => a !== '--dry-run');
  if (unknown.length > 0) {
    console.error('usage: publish.mjs [--dry-run]');
    return 2;
  }
  const preFile = join(root, '.changeset', 'pre.json');
  return runRelease({
    dryRun: argv.includes('--dry-run'),
    env: process.env,
    changesetFiles: readdirSync(join(root, '.changeset')).map((f) => `.changeset/${f}`),
    preMode: existsSync(preFile) && JSON.parse(readFileSync(preFile, 'utf8')).mode === 'pre',
    pkgs: Object.values(PKG_DIRS).map((dir) => {
      const { name, version } = JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8'));
      return { name, version };
    }),
    published: isPublished,
    pack: packer(root),
    publish: publisher(root),
    log: (m) => console.log(m),
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv));
