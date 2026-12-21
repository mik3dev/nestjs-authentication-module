#!/usr/bin/env node
// Fails a "Version Packages" PR (head branch changeset-release/*) that changes anything but what
// `pnpm version-packages` writes: package versions and internal ranges, CHANGELOGs, .changeset/ and
// workspace-only lockfile lines. Stdlib only, no install.
// Usage: node scripts/check-version-pr.mjs --base <sha> --head <sha>
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const FIXED_GROUP = new Set(['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth']);
const PKG_DIRS = new Set(['auth-crypto', 'auth-password', 'auth-envelope', 'nestjs-auth']);
const DEP_FIELDS = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/;
const INTERNAL_RANGE = /^(?:workspace:(?:[\^~*]|[\^~]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)|[\^~]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)$/;
const LOCK_LINE = /^[+-]\s+(?:specifier|version): (?:workspace:\S+|link:[\w./-]+)\s*$/;
const INTERNAL = '<internal>';

function parse(text) {
  try {
    const v = JSON.parse(text);
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

/** The manifest without `version` and with every fixed-group dependency value replaced by a placeholder. */
function normalized(manifest) {
  const out = { ...manifest };
  delete out.version;
  for (const field of DEP_FIELDS) {
    const deps = out[field];
    if (deps === null || typeof deps !== 'object') continue;
    out[field] = Object.fromEntries(Object.entries(deps).map(([k, v]) => [k, FIXED_GROUP.has(k) ? INTERNAL : v]));
  }
  return out;
}

/** True when the head's internal (fixed-group) ranges are workspace: or plain semver ranges. */
function internalRangesOk(manifest) {
  return DEP_FIELDS.every((field) =>
    Object.entries(manifest[field] ?? {}).every(([k, v]) => !FIXED_GROUP.has(k) || (typeof v === 'string' && INTERNAL_RANGE.test(v))),
  );
}

/** True when two package.json texts differ only in `version` (semver) and fixed-group dependency ranges. */
export function manifestChangeOk(beforeText, afterText) {
  const before = parse(beforeText);
  const after = parse(afterText);
  if (!before || !after || typeof after.version !== 'string' || !SEMVER.test(after.version)) return false;
  if (!internalRangesOk(after)) return false;
  return JSON.stringify(normalized(before)) === JSON.stringify(normalized(after));
}

/** True when every changed (`+` / `-`) lockfile line is a workspace / link `specifier:` or `version:` line. */
export function lockfileLinesOk(lines) {
  return lines.every((l) => LOCK_LINE.test(l));
}

/** The violation for one changed path, or null. deps: before(path) / after(path) -> text | null, lockLines(). */
function pathViolation({ status, path }, deps) {
  if (path.startsWith('.changeset/')) return null;
  const pkg = path.match(/^packages\/([^/]+)\/(package\.json|CHANGELOG\.md)$/);
  if (pkg && PKG_DIRS.has(pkg[1])) {
    if (pkg[2] === 'CHANGELOG.md') return ['A', 'M'].includes(status) ? null : `${path}: may only be added or modified`;
    if (status !== 'M') return `${path}: may only be modified`;
    return manifestChangeOk(deps.before(path), deps.after(path)) ? null : `${path}: only version and internal ranges may change`;
  }
  if (path === 'pnpm-lock.yaml') {
    return status === 'M' && lockfileLinesOk(deps.lockLines()) ? null : 'pnpm-lock.yaml: only workspace specifier / version lines may change';
  }
  return `${path}: not allowed in a Version Packages PR`;
}

/** Violations for a Version Packages PR's changed files (`{ status, path }`, renames split). Empty = OK. */
export function checkVersionPr(changes, deps) {
  return changes.map((c) => pathViolation(c, deps)).filter((v) => v !== null);
}

function parseArgs(argv) {
  if (argv.length !== 4 || argv[0] !== '--base' || argv[2] !== '--head') return null;
  if ([argv[1], argv[3]].some((v) => v === '' || v.startsWith('-'))) return null;
  return { base: argv[1], head: argv[3] };
}

const git = (args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });

/** A file's text at a revision, or null when it does not exist there. */
function show(rev, path) {
  try {
    return git(['show', `${rev}:${path}`]);
  } catch {
    return null;
  }
}

function main(argv) {
  const args = parseArgs(argv.slice(2));
  if (!args) {
    console.error('usage: check-version-pr.mjs --base <sha> --head <sha>');
    return 2;
  }
  const range = `${args.base}...${args.head}`;
  let changes;
  let mergeBase;
  try {
    mergeBase = git(['merge-base', args.base, args.head]).trim();
    changes = git(['diff', '--name-status', '--no-renames', range])
      .split('\n')
      .filter(Boolean)
      .map((l) => {
        const [status, path] = l.split('\t');
        return { status, path };
      });
  } catch {
    console.error('check-version-pr: could not diff the PR');
    return 1;
  }
  const violations = checkVersionPr(changes, {
    before: (p) => show(mergeBase, p),
    after: (p) => show(args.head, p),
    lockLines: () =>
      git(['diff', '--unified=0', range, '--', 'pnpm-lock.yaml'])
        .split('\n')
        .filter((l) => /^[+-]/.test(l) && !/^(?:\+\+\+|---) /.test(l)),
  });
  for (const v of violations) console.error(`check-version-pr: ${v}`);
  if (violations.length > 0) return 1;
  console.log(`version PR check ok (${changes.length} files)`);
  return 0;
}

function isEntry() {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntry()) process.exit(main(process.argv));
