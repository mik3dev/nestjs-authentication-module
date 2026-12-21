#!/usr/bin/env node
// Packs a package with `pnpm pack` and fails if the tarball's package.json still
// has a `workspace:` range (pnpm rewrites them on pack; a leftover means a broken publish).
// Usage: node scripts/check-pack.mjs <pkgDir>
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEP_FIELDS = ['dependencies', 'peerDependencies', 'optionalDependencies'];

/** Names whose dependency / peer / optional value starts with `workspace:`. */
export function findWorkspaceRanges(manifest) {
  const found = [];
  for (const field of DEP_FIELDS) {
    const deps = manifest?.[field];
    if (deps === null || typeof deps !== 'object') continue;
    for (const [name, range] of Object.entries(deps)) {
      if (typeof range === 'string' && range.startsWith('workspace:')) found.push(name);
    }
  }
  return found;
}

/** The package.json inside a packed tarball (`package/package.json`). */
export function tarballManifest(tgz) {
  return JSON.parse(execFileSync('tar', ['-xzOf', tgz, 'package/package.json'], { encoding: 'utf8' }));
}

function packedManifest(pkgDir) {
  const out = mkdtempSync(join(tmpdir(), 'check-pack-'));
  try {
    execFileSync('pnpm', ['pack', '--pack-destination', out], {
      cwd: pkgDir,
      stdio: 'ignore',
    });
    const tgz = readdirSync(out).find((f) => f.endsWith('.tgz'));
    if (!tgz) throw new Error('pnpm pack produced no tarball');
    return tarballManifest(join(out, tgz));
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}

function main(argv) {
  const dir = argv[2];
  if (!dir) {
    console.error('usage: check-pack.mjs <pkgDir>');
    return 2;
  }
  let manifest;
  try {
    manifest = packedManifest(resolve(dir));
  } catch {
    console.error(`check-pack: could not pack ${dir}`);
    return 1;
  }
  const bad = findWorkspaceRanges(manifest);
  if (bad.length > 0) {
    console.error(`${manifest.name}: packed manifest still has workspace: ranges for: ${bad.join(', ')}`);
    return 1;
  }
  console.log(`${manifest.name}@${manifest.version}: no workspace: ranges in the packed manifest`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv));
