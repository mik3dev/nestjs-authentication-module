#!/usr/bin/env node
// Fails a "Version Packages" PR (head branch changeset-release/*) that changes anything but what
// `pnpm version-packages` writes: package versions and internal ranges, CHANGELOGs, consumed changesets
// (deleted, copied under .changeset/pre/), pre.json bookkeeping and fixed-group importer lines of the lockfile.
// Stdlib only, no install. CI runs the base revision's copy of this file (the PR cannot rewrite it).
// Usage: node scripts/check-version-pr.mjs --base <sha> --head <sha>
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const FIXED_GROUP = new Set(['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth']);
const PKG_DIRS = new Set(['auth-crypto', 'auth-password', 'auth-envelope', 'nestjs-auth']);
const DEP_FIELDS = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/;
const INTERNAL_RANGE = /^(?:workspace:(?:[\^~*]|[\^~]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)|[\^~]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)$/;
const LOCK_VALUE = /^ {8}(specifier|version): (\S+)$/;
const PRE_BOOKKEEPING = ['changesets', 'initialVersions'];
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

/** True when `link:<rel>` from the importer dir resolves to one of the four package dirs inside the workspace. */
function linkOk(importer, value) {
  const rel = value.startsWith('link:') ? value.slice(5) : null;
  if (rel === null || rel === '' || rel.startsWith('/') || rel.includes('\\')) return false;
  const target = posix.normalize(posix.join(importer === '.' ? '' : importer, rel));
  const m = target.match(/^packages\/([^/]+)$/);
  return m !== null && PKG_DIRS.has(m[1]);
}

/**
 * True when the lockfile is unchanged except, line for line, the `specifier:` (a valid internal range) and
 * `version:` (a `link:` to a fixed-group package dir) of fixed-group dependencies under `importers:`.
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
    const a = line.match(LOCK_VALUE);
    const b = before[i].match(LOCK_VALUE);
    const c = ctx[i];
    if (!a || !b || a[1] !== b[1] || !c || JSON.stringify(c) !== JSON.stringify(beforeCtx[i]) || !FIXED_GROUP.has(c.dep)) return false;
    return a[1] === 'specifier' ? INTERNAL_RANGE.test(a[2]) : linkOk(c.importer, a[2]);
  });
}

/** The violation for one changed path, or null. deps: before(path) / after(path) -> text | null. */
function pathViolation({ status, path }, deps) {
  if (path === '.changeset/pre.json') {
    return status === 'M' && preStateChangeOk(deps.before(path), deps.after(path)) ? null : `${path}: only its changesets / initialVersions may change`;
  }
  if (path.startsWith('.changeset/')) return changesetPathOk(status, path) ? null : `${path}: not allowed in a Version Packages PR`;
  const pkg = path.match(/^packages\/([^/]+)\/(package\.json|CHANGELOG\.md)$/);
  if (pkg && PKG_DIRS.has(pkg[1])) {
    if (pkg[2] === 'CHANGELOG.md') return ['A', 'M'].includes(status) ? null : `${path}: may only be added or modified`;
    if (status !== 'M') return `${path}: may only be modified`;
    return manifestChangeOk(deps.before(path), deps.after(path)) ? null : `${path}: only version and internal ranges may change`;
  }
  if (path === 'pnpm-lock.yaml') {
    return status === 'M' && lockfileChangeOk(deps.before(path), deps.after(path))
      ? null
      : 'pnpm-lock.yaml: only fixed-group importer specifier / link lines may change';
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
