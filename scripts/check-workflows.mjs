#!/usr/bin/env node
// Guards the release workflows: line/regex checks on block-style YAML (stdlib only, no YAML parser).
// Usage: node scripts/check-workflows.mjs
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SHA_PIN = /^[^@\s]+@[0-9a-f]{40}$/;
const PUBLISH_CMDS = [
  /\b(?:npm|pnpm|yarn|bun)\b.*\bpublish\b/,
  /\bchangeset\s+publish\b/,
  /\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?release\b/,
];
const NPM_CREDENTIAL = /NPM_TOKEN|NODE_AUTH_TOKEN|_authToken/;
const OTHER_SECRET = /secrets(?!\.GITHUB_TOKEN\b)/;
const USES_KEY = /(?:^|[\s{,-])["']?uses["']?\s*:\s*["']?([^\s"',}]+)/g;

/** Lines of the workflow with full-line comments removed. */
function codeLines(text) {
  return text.split('\n').filter((l) => !/^\s*#/.test(l));
}

/** A line without `${{ ... }}` expressions and without a trailing comment. */
function bare(line) {
  return line.replace(/\$\{\{.*?\}\}/g, '').replace(/\s+#.*$/, '');
}

/** Violations for flow-style YAML (`{` or `[`), which the line checks cannot read. Only `branches: [main]` is allowed. */
function flowStyle(lines) {
  return lines
    .filter((l) => /[{[]/.test(bare(l)) && bare(l).trim() !== 'branches: [main]')
    .map((l) => `flow-style YAML is not allowed (use block style): ${l.trim()}`);
}

/** Violations for every `uses:` (quoted or not, anywhere) not pinned to a 40-hex commit SHA (local `./` excepted). */
function unpinnedUses(lines) {
  const out = [];
  for (const line of lines) {
    for (const m of bare(line).matchAll(USES_KEY)) {
      if (m[1].startsWith('./')) continue;
      if (!SHA_PIN.test(m[1])) out.push(`action not pinned to a full commit SHA: ${m[1]}`);
    }
  }
  return out;
}

/** Normalized child lines of the block that starts at lines[start] (strictly deeper indent). */
function children(lines, start) {
  const indent = lines[start].match(/^\s*/)[0].length;
  const out = [];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() === '') continue;
    if (l.match(/^\s*/)[0].length <= indent) break;
    out.push(l.trim().replace(/\s+/g, ' '));
  }
  return out;
}

/** Violations unless the `permissions:` block at the given line is exactly `expected`. */
function permissionsExactly(lines, matcher, expected, label) {
  const idx = lines.findIndex((l) => matcher.test(l));
  if (idx === -1) return [`${label}: permissions block missing`];
  const got = children(lines, idx).sort().join('|');
  return got === [...expected].sort().join('|') ? [] : [`${label}: permissions must be exactly ${expected.join(', ')}`];
}

/** Normalized lines of the top-level `on:` block (comments dropped, whitespace collapsed). */
function triggerBlock(lines) {
  const start = lines.findIndex((l) => /^on:/.test(l));
  if (start === -1) return null;
  const block = [lines[start].trim()];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() !== '' && !/^\s/.test(l)) break;
    if (l.trim() !== '') block.push(l.trim().replace(/\s+/g, ' '));
  }
  return block;
}

/** Violations for `.github/workflows/release-pr.yml` (empty = OK). */
export function checkReleasePr(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('release-pr has a duplicate on: key');
  const on = triggerBlock(lines);
  if (!on || on.join('|') !== 'on:|push:|branches: [main]') {
    out.push('release-pr must trigger only on push to branches: [main]');
  }
  out.push(...flowStyle(lines));
  if (lines.some((l) => /["']?id-token["']?\s*:/.test(l))) out.push('release-pr must not have an id-token permission');
  if (lines.some((l) => /^\s*(?:-\s+)?["']?publish["']?\s*:/.test(l))) {
    out.push('changesets/action must not have a publish input');
  }
  if (lines.some((l) => /\b(?:write|read)-all\b/.test(l))) out.push('release-pr must not use write-all / read-all');
  if (lines.some((l) => PUBLISH_CMDS.some((re) => re.test(bare(l))))) out.push('release-pr must not run a publish or release command');
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push('release-pr must not reference an npm credential');
  if (lines.some((l) => OTHER_SECRET.test(l))) out.push('release-pr may only use secrets.GITHUB_TOKEN');
  out.push(...permissionsExactly(lines, /^permissions:\s*$/, ['contents: read'], 'top-level'));
  const job = lines.findIndex((l) => /^  version:\s*$/.test(l));
  if (job === -1) out.push('release-pr must have a version job');
  else {
    out.push(
      ...permissionsExactly(
        lines.slice(job),
        /^ {4}permissions:\s*$/,
        ['contents: write', 'pull-requests: write'],
        'version job',
      ),
    );
  }
  if (lines.filter((l) => /^\s*["']?permissions["']?\s*:/.test(l)).length !== 2) {
    out.push('release-pr must have exactly two permissions blocks (top-level and version job)');
  }
  out.push(...unpinnedUses(lines));
  return out;
}

/** Violations for `.github/workflows/publish.yml` (empty = OK). Task 4 extends this. */
export function checkPublish(text) {
  const lines = codeLines(text);
  return [...flowStyle(lines), ...unpinnedUses(lines)];
}

function main() {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', '.github', 'workflows');
  const targets = [
    ['release-pr.yml', checkReleasePr],
    ['publish.yml', checkPublish],
  ];
  let failed = false;
  for (const [file, check] of targets) {
    const path = join(dir, file);
    if (!existsSync(path)) {
      if (file === 'release-pr.yml') {
        console.error(`${file}: missing`);
        failed = true;
      }
      continue;
    }
    for (const v of check(readFileSync(path, 'utf8'))) {
      console.error(`${file}: ${v}`);
      failed = true;
    }
  }
  return failed ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main());
