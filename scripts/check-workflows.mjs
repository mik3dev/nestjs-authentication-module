#!/usr/bin/env node
// Guards the release workflows: line/regex checks on block-style YAML (stdlib only, no YAML parser).
// Usage: node scripts/check-workflows.mjs
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SHA_PIN = /^[^@\s]+@[0-9a-f]{40}$/;
const PUBLISH_CMD = /\b(?:npm|pnpm)\s+publish\b|\bchangeset\s+publish\b/;

/** Lines of the workflow with full-line comments removed. */
function codeLines(text) {
  return text.split('\n').filter((l) => !/^\s*#/.test(l));
}

/** Violations for every `uses:` that is not pinned to a 40-hex commit SHA (local `./` actions excepted). */
function unpinnedUses(lines) {
  const out = [];
  for (const line of lines) {
    const m = /^\s*(?:-\s+)?uses:\s*(\S+)/.exec(line);
    if (!m) continue;
    const ref = m[1].replace(/^['"]|['"]$/g, '');
    if (ref.startsWith('./')) continue;
    if (!SHA_PIN.test(ref)) out.push(`action not pinned to a full commit SHA: ${ref}`);
  }
  return out;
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
  const on = triggerBlock(lines);
  if (!on || on.join('|') !== 'on:|push:|branches: [main]') {
    out.push('release-pr must trigger only on push to branches: [main]');
  }
  if (lines.some((l) => /^\s*id-token\s*:/.test(l))) out.push('release-pr must not have an id-token permission');
  if (lines.some((l) => /^\s*publish\s*:/.test(l))) out.push('changesets/action must not have a publish input');
  if (lines.some((l) => PUBLISH_CMD.test(l))) out.push('release-pr must not run a publish command');
  out.push(...unpinnedUses(lines));
  return out;
}

/** Violations for `.github/workflows/publish.yml` (empty = OK). Task 4 extends this. */
export function checkPublish(text) {
  return unpinnedUses(codeLines(text));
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
