#!/usr/bin/env node
// Writes the GitHub release body of a version (publish.yml): the CHANGELOG section of each package, each
// under a `## <package>` heading, in the order the CHANGELOG files are given (all four are included, a
// dependency-only section too: the four versions move together). The text goes file to file, never through a shell.
// Usage: node scripts/release-notes.mjs <version> <out.md> <CHANGELOG.md>...
import { readFileSync, writeFileSync } from 'node:fs';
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

/** The package name from the CHANGELOG's `# <name>` title line. Throws when there is none. */
function packageTitle(text) {
  const m = text.match(/^# (\S+)\s*$/m);
  if (!m) throw new Error('CHANGELOG has no package title');
  return m[1];
}

/** Release notes of `version`: every entry ({ text } = a CHANGELOG file) under a `## <package>` heading, in order. */
export function combinedNotes(entries, version) {
  return entries
    .map(({ text }) => `## ${packageTitle(text)}\n\n${changelogSection(text, version)}`)
    .join('\n\n');
}

function main(argv) {
  const [version, out, ...files] = argv.slice(2);
  if (!version || !out || files.length === 0) {
    console.error('usage: release-notes.mjs <version> <out.md> <CHANGELOG.md>...');
    return 2;
  }
  try {
    const notes = combinedNotes(files.map((f) => ({ text: readFileSync(f, 'utf8') })), version);
    writeFileSync(out, `${notes}\n`);
    return 0;
  } catch (err) {
    console.error(`release-notes: ${err.message}`);
    return 1;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv));
