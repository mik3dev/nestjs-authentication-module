#!/usr/bin/env node
// Fails a "Version Packages" PR (head branch changeset-release/*) that changes anything but what
// `pnpm version-packages` writes: package versions, CHANGELOGs, consumed changesets (deleted, copied under
// .changeset/pre/) and pre.json bookkeeping, or, once the base is in exit mode, the whole pre state deleted.
// Fixed-group dependency values and lockfile specifiers stay byte-identical; a lockfile link line may only still
// point at its own package dir. Every changed file must be a mode 100644 blob, and no `.github/` change is
// allowed. Stdlib only, no install. CI runs the base revision's copy of this file, but the PR's own ci.yml runs
// it: the `version-pr` check must be required on main.
// Usage: node scripts/check-version-pr.mjs --base <sha> --head <sha>
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const FIXED_GROUP = new Set(['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth']);
const PKG_DIRS = new Set(['auth-crypto', 'auth-password', 'auth-envelope', 'nestjs-auth']);
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/;
const LOCK_VERSION = /^ {8}version: (\S+)$/;
const PRE_BOOKKEEPING = ['changesets', 'initialVersions'];
const PRE_STATE = /^\.changeset\/pre(?:\.json|\/[^/]+\.md)$/;
const BLOB = '100644';
const NONE = '000000';

function parse(text) {
  try {
    const v = JSON.parse(text);
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

/** The manifest without `version`. */
function withoutVersion(manifest) {
  const out = { ...manifest };
  delete out.version;
  return out;
}

/**
 * True when two package.json texts differ only in `version` (semver). Every dependency value, fixed-group
 * ones included (`workspace:^` stays `workspace:^`: no downgrade pin), must stay byte-identical.
 */
export function manifestChangeOk(beforeText, afterText) {
  const before = parse(beforeText);
  const after = parse(afterText);
  if (!before || !after || typeof after.version !== 'string' || !SEMVER.test(after.version)) return false;
  return JSON.stringify(withoutVersion(before)) === JSON.stringify(withoutVersion(after));
}

/**
 * True when a consumed-changeset path change is what `changeset version` (3.x, pre mode) does: delete a
 * `.changeset/<id>.md` (not README.md) and write `.changeset/pre/<id>.md`. `pre.json` is checked separately.
 */
export function changesetPathOk(status, path) {
  if (/^\.changeset\/[^/]+\.md$/.test(path)) return status === 'D' && path !== '.changeset/README.md';
  if (/^\.changeset\/pre\/[^/]+\.md$/.test(path)) return status === 'A' || status === 'M';
  return false;
}

/** True when `.changeset/pre.json` keeps `mode` / `tag` (and every other key) and only its bookkeeping arrays changed. */
export function preStateChangeOk(beforeText, afterText) {
  const before = parse(beforeText);
  const after = parse(afterText);
  if (!before || !after || before.mode !== after.mode || before.tag !== after.tag) return false;
  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  for (const k of keys) {
    if (PRE_BOOKKEEPING.includes(k)) {
      const v = after[k];
      if (v !== undefined && (v === null || typeof v !== 'object')) return false;
    } else if (JSON.stringify(before[k]) !== JSON.stringify(after[k])) return false;
  }
  return true;
}

/** Strips one pair of YAML quotes from a mapping key. */
const unquoteKey = (k) => k.replace(/^(["'])(.*)\1$/, '$2');

/** For each lockfile line: the importer and dependency it belongs to (null outside `importers:`). */
function lockContexts(lines) {
  let inImporters = false;
  let importer = null;
  let dep = null;
  return lines.map((l) => {
    if (/^\S/.test(l)) {
      inImporters = l === 'importers:';
      importer = null;
      dep = null;
    } else if (inImporters) {
      const m2 = l.match(/^ {2}(\S.*):$/);
      const m6 = l.match(/^ {6}(\S.*):$/);
      if (m2) {
        importer = unquoteKey(m2[1]);
        dep = null;
      } else if (m6) dep = unquoteKey(m6[1]);
      else if (/^ {4}\S/.test(l)) dep = null;
    }
    return inImporters && importer !== null && dep !== null ? { importer, dep } : null;
  });
}

/** True when `link:<rel>` from the importer dir resolves to the dependency's own package dir (`packages/<dir>`). */
function linkOk(importer, dep, value) {
  const rel = value.startsWith('link:') ? value.slice(5) : null;
  if (rel === null || rel === '' || rel.startsWith('/') || rel.includes('\\')) return false;
  const target = posix.normalize(posix.join(importer === '.' ? '' : importer, rel));
  return target === `packages/${dep.slice('@mik3dev/'.length)}`;
}

/**
 * True when the lockfile is unchanged except, line for line, the `version:` line of a fixed-group dependency
 * under `importers:`, which must still be a `link:` to that dependency's own package dir. Specifiers never change.
 */
export function lockfileChangeOk(beforeText, afterText) {
  if (typeof beforeText !== 'string' || typeof afterText !== 'string') return false;
  const before = beforeText.split('\n');
  const after = afterText.split('\n');
  if (before.length !== after.length) return false;
  const ctx = lockContexts(after);
  const beforeCtx = lockContexts(before);
  return after.every((line, i) => {
    if (line === before[i]) return true;
    const a = line.match(LOCK_VERSION);
    const c = ctx[i];
    if (!a || !LOCK_VERSION.test(before[i]) || !c || JSON.stringify(c) !== JSON.stringify(beforeCtx[i]) || !FIXED_GROUP.has(c.dep)) return false;
    return linkOk(c.importer, c.dep, a[1]);
  });
}

/** True when the change keeps a regular non-executable blob: A/M/D only, mode 100644 on each side that exists. */
function modeOk({ status, oldMode, newMode }) {
  if (status === 'A') return oldMode === NONE && newMode === BLOB;
  if (status === 'D') return oldMode === BLOB && newMode === NONE;
  return status === 'M' && oldMode === BLOB && newMode === BLOB;
}

/**
 * True for a file `changeset version` deletes when it leaves pre mode (`pre.json`, `pre/<id>.md`). The mode is read
 * from the base, so `changeset pre exit` must already be on main: a PR cannot switch to exit mode by itself.
 */
function preExitDeletion({ status, path }, deps) {
  return status === 'D' && PRE_STATE.test(path) && parse(deps.before('.changeset/pre.json'))?.mode === 'exit';
}

/** The violation for one changed path, or null. deps: before(path) / after(path) -> text | null. */
function pathViolation(change, deps) {
  const { status, path } = change;
  if (path.startsWith('.github/')) return `${path}: .github/ changes are never allowed in a Version Packages PR`;
  if (!modeOk(change)) return `${path}: must stay a mode 100644 file (no symlink, gitlink, executable bit or mode change)`;
  if (preExitDeletion(change, deps)) return null;
  if (path === '.changeset/pre.json') {
    return status === 'M' && preStateChangeOk(deps.before(path), deps.after(path)) ? null : `${path}: only its changesets / initialVersions may change`;
  }
  if (path.startsWith('.changeset/')) return changesetPathOk(status, path) ? null : `${path}: not allowed in a Version Packages PR`;
  const pkg = path.match(/^packages\/([^/]+)\/(package\.json|CHANGELOG\.md)$/);
  if (pkg && PKG_DIRS.has(pkg[1])) {
    if (pkg[2] === 'CHANGELOG.md') return ['A', 'M'].includes(status) ? null : `${path}: may only be added or modified`;
    if (status !== 'M') return `${path}: may only be modified`;
    return manifestChangeOk(deps.before(path), deps.after(path)) ? null : `${path}: only version may change`;
  }
  if (path === 'pnpm-lock.yaml') {
    return status === 'M' && lockfileChangeOk(deps.before(path), deps.after(path))
      ? null
      : 'pnpm-lock.yaml: only a fixed-group importer link to its own package dir may change';
  }
  return `${path}: not allowed in a Version Packages PR`;
}

/** Violations for a Version Packages PR's changed files (`{ status, path, oldMode, newMode }`, renames split). Empty = OK. */
export function checkVersionPr(changes, deps) {
  return changes.map((c) => pathViolation(c, deps)).filter((v) => v !== null);
}

/** `git diff --raw -z` output -> `{ status, path, oldMode, newMode }[]` (`:old new sha sha status\0path\0`). */
export function parseRawDiff(out) {
  const parts = out.split('\0');
  const changes = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const m = parts[i].match(/^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z])\d*$/);
    if (!m) throw new Error('unexpected git diff --raw line');
    changes.push({ status: m[3], path: parts[i + 1], oldMode: m[1], newMode: m[2] });
  }
  return changes;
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
    changes = parseRawDiff(git(['diff', '--raw', '-z', '--no-renames', '--no-abbrev', range]));
  } catch {
    console.error('check-version-pr: could not diff the PR');
    return 1;
  }
  const violations = checkVersionPr(changes, {
    before: (p) => show(mergeBase, p),
    after: (p) => show(args.head, p),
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
