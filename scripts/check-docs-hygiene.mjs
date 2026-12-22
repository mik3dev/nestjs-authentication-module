#!/usr/bin/env node
// Fails when tracked markdown contains an email address or secret-looking text.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The repo root (from this script's location), so the scan never depends on the cwd. */
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

const EMAIL = /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.\p{L}{2,}(?![\p{L}\p{N}-])/gu;
const ALLOWED_EXACT = new Set(['noreply@anthropic.com', 'noreply@github.com']);

/** Email-like strings that are not example placeholders or known noreply trailers. */
export function findEmails(text) {
  return (text.match(EMAIL) ?? []).filter((e) => {
    if (ALLOWED_EXACT.has(e.toLowerCase())) return false;
    return !/@(?:[A-Za-z0-9-]+\.)*example\.(?:com|org)$/i.test(e);
  });
}

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/,
  /\bnpm_[A-Za-z0-9]{36,}\b/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  /\bgh[pousr]_[A-Za-z0-9]{36,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
  /\b(?:refresh|token)\w*\W{0,4}[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/i,
  /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}\W{0,4}(?:refresh|token)/i,
];

/** Secret-looking matches (key headers, npm/GitHub tokens, refresh-token-shaped runs). */
export function findSecrets(text) {
  return SECRET_PATTERNS.flatMap((re) => {
    const m = text.match(re);
    return m ? [m[0]] : [];
  });
}

/** True for tracked markdown the hygiene scan covers. */
export function isScanned(file) {
  if (file.includes('node_modules/')) return false;
  if (/^[^/]+\.md$/i.test(file)) return true;
  if (/^docs\/.+\.md$/i.test(file)) return true;
  if (/^skills\/.+\.md$/i.test(file)) return true;
  if (/^\.changeset\/[^/]+\.md$/i.test(file)) return true;
  if (/^packages\/[^/]+\/(?:README|CHANGELOG)\.md$/i.test(file)) return true;
  return /^examples\/(?:.+\/)?README\.md$/i.test(file);
}

function main() {
  const files = execFileSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], { encoding: 'utf8', cwd: ROOT })
    .split('\0')
    .filter((f) => f && isScanned(f));
  if (files.length === 0) {
    console.error('docs hygiene: no files scanned');
    process.exit(1);
  }
  let bad = 0;
  for (const file of files) {
    let content;
    try {
      content = readFileSync(join(ROOT, file), 'utf8');
    } catch {
      console.error(`${file}: unreadable`);
      bad++;
      continue;
    }
    const lines = content.split('\n');
    lines.forEach((line, i) => {
      // Never echo the matched text: it may be personal or secret.
      if (findEmails(line).length > 0) {
        console.error(`${file}:${i + 1}: email address`);
        bad++;
      }
      if (findSecrets(line).length > 0) {
        console.error(`${file}:${i + 1}: secret-looking text`);
        bad++;
      }
    });
  }
  if (bad > 0) process.exit(1);
  console.log(`docs hygiene ok (${files.length} files)`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
