#!/usr/bin/env node
// Prints the CHANGELOG section of one version (the GitHub release body written by publish.yml).
// Usage: node scripts/release-notes.mjs <CHANGELOG.md> <version>
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** The body under `## <version>` up to the next `## ` heading, trimmed. Throws when there is none. */
export function changelogSection(text, version) {
  const lines = text.split('\n');
  const start = lines.findIndex((l) => l.trim() === `## ${version}`);
  if (start === -1) throw new Error(`no CHANGELOG section for ${version}`);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => /^## /.test(l));
  return (end === -1 ? rest : rest.slice(0, end)).join('\n').trim();
}

function main(argv) {
  const [file, version] = argv.slice(2);
  if (!file || !version) {
    console.error('usage: release-notes.mjs <CHANGELOG.md> <version>');
    return 2;
  }
  try {
    console.log(changelogSection(readFileSync(file, 'utf8'), version));
    return 0;
  } catch (err) {
    console.error(`release-notes: ${err.message}`);
    return 1;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv));
