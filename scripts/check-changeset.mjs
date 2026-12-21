#!/usr/bin/env node
// Fails a PR that changes a published package without a changeset.
// Usage: node scripts/check-changeset.mjs --base <sha> --head <sha> --branch <name> --author <login>
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const MESSAGE =
  'this PR changes a published package; add a changeset (pnpm changeset) or an empty one (pnpm changeset --empty)';
const RELEASE_BRANCH_PREFIX = 'changeset-release/';
const RELEASE_AUTHOR = 'github-actions[bot]';
const EXEMPT_AUTHORS = new Set(['renovate[bot]']);
// Published surface: a package's source and manifest.
const PUBLISHED = /^packages\/[^/]+\/(src\/|package\.json$)/;
const NOT_PUBLISHED = /(\.spec\.|\.test\.|\/__fixtures__\/)/;

/** Whether the PR must carry a changeset, with a short reason. */
export function needsChangeset({ files, branch, author }) {
  if (branch.startsWith(RELEASE_BRANCH_PREFIX) && author === RELEASE_AUTHOR) {
    return { required: false, reason: 'release branch' };
  }
  if (EXEMPT_AUTHORS.has(author)) return { required: false, reason: 'exempt author' };
  const hit = files.find((f) => PUBLISHED.test(f) && !NOT_PUBLISHED.test(f));
  return hit
    ? { required: true, reason: `published file changed: ${hit}` }
    : { required: false, reason: 'no published file changed' };
}

/** True if any file is a `.changeset/*.md` other than README.md. */
export function hasChangeset(files) {
  return files.some((f) => /^\.changeset\/[^/]+\.md$/.test(f) && f !== '.changeset/README.md');
}

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i += 2) {
    const key = argv[i];
    if (!key?.startsWith('--') || argv[i + 1] === undefined) return null;
    out[key.slice(2)] = argv[i + 1];
  }
  return ['base', 'head', 'branch', 'author'].every((k) => typeof out[k] === 'string') ? out : null;
}

function changedFiles(filter, base, head) {
  return execFileSync('git', ['diff', '--name-only', `--diff-filter=${filter}`, `${base}...${head}`], {
    encoding: 'utf8',
  })
    .split('\n')
    .filter(Boolean);
}

function main(argv) {
  const args = parseArgs(argv);
  if (!args) {
    console.error('usage: check-changeset.mjs --base <sha> --head <sha> --branch <name> --author <login>');
    return 2;
  }
  let changed;
  let added;
  try {
    changed = changedFiles('ADMR', args.base, args.head);
    added = changedFiles('A', args.base, args.head);
  } catch {
    console.error('check-changeset: could not diff the PR');
    return 1;
  }
  const { required, reason } = needsChangeset({ files: changed, branch: args.branch, author: args.author });
  if (required && !hasChangeset(added)) {
    console.error(MESSAGE);
    return 1;
  }
  console.log(`changeset check ok: ${required ? 'changeset present' : reason}`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv));
