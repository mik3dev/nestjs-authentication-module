// Extracts the fenced `ts` blocks of a markdown file into tests/readme-snippets/src/snippet-<n>.ts
// so `tsc --noEmit` typechecks them against the built dist. A block preceded by
// `<!-- snippet:skip -->` is left out. Usage: node scripts/check-readme-snippets.mjs <markdown>
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SKIP = '<!-- snippet:skip -->';
const FENCE = /^```(\S*)\s*$/;

/** @returns {{ lang: string, code: string }[]} the `ts` blocks, in order, minus skipped ones */
export function extractSnippets(markdown) {
  const lines = markdown.split('\n');
  const snippets = [];
  let open = null;
  let previous = '';
  for (const line of lines) {
    if (open) {
      if (line.trimEnd() === '```') {
        if (open.lang === 'ts' && !open.skip) snippets.push({ lang: 'ts', code: open.lines.map(l => `${l}\n`).join('') });
        open = null;
      } else {
        open.lines.push(line);
      }
    } else {
      const match = FENCE.exec(line);
      if (match) open = { lang: match[1], skip: previous === SKIP, lines: [] };
    }
    if (line.trim() !== '') previous = line.trim();
  }
  if (open) throw new Error('unterminated code fence');
  return snippets;
}

function main(file) {
  const outDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'tests', 'readme-snippets', 'src');
  const snippets = extractSnippets(readFileSync(resolve(file), 'utf8'));
  if (snippets.length === 0) throw new Error('no ts snippets found');
  mkdirSync(outDir, { recursive: true });
  for (const name of readdirSync(outDir)) if (/^snippet-\d+\.ts$/.test(name)) rmSync(join(outDir, name));
  snippets.forEach((snippet, i) => {
    // `export {}` keeps each file a module, so top-level names never collide across snippets
    writeFileSync(join(outDir, `snippet-${i + 1}.ts`), `${snippet.code}\nexport {};\n`);
  });
  console.log(`extracted ${snippets.length} snippet(s) from ${file}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!process.argv[2]) throw new Error('usage: check-readme-snippets.mjs <markdown file>');
  main(process.argv[2]);
}
