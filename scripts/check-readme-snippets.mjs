// Extracts the fenced TypeScript blocks of a markdown file into tests/readme-snippets/src/snippet-<n>.ts
// so `tsc --noEmit` typechecks them against the built dist. A block preceded by
// `<!-- snippet:skip -->` is left out. Usage: node scripts/check-readme-snippets.mjs <markdown>
//
// Fences: three or more backticks or tildes (up to 3 spaces of indent); a block closes only on the same
// character with at least the opener's length. The language is the first word of the info string,
// lowercased, so `ts title="a.ts"` and `TS` work. `ts` and `typescript` are extracted;
// tsx, mts, cts, typescriptreact and `ts{1}`-style attached attributes throw, since they would otherwise
// be dropped unchecked. Every other language (including ones that merely start with `ts`) is ignored.
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SKIP = '<!-- snippet:skip -->';
// exact TypeScript variants it cannot typecheck, or `ts` / `typescript` with attached attributes (`ts{1}`)
const UNSUPPORTED_TS = /^(tsx|mts|cts|typescriptreact|(ts|typescript)[{:=].*)$/;
const OPEN = /^ {0,3}(`{3,}|~{3,})(.*)$/;

/** @returns {{ lang: string, code: string }[]} the `ts` blocks, in order, minus skipped ones */
export function extractSnippets(markdown) {
  const snippets = [];
  let open = null;
  let previous = '';
  for (const line of markdown.split(/\r?\n/)) {
    if (open) {
      const closer = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(line);
      if (closer && closer[1][0] === open.char && closer[1].length >= open.length) {
        if (open.ts && !open.skip) snippets.push({ lang: 'ts', code: open.lines.map(l => `${l}\n`).join('') });
        open = null;
      } else {
        open.lines.push(line);
      }
    } else {
      const match = OPEN.exec(line);
      if (match) {
        const info = match[2].trim();
        const lang = (info.split(/\s+/)[0] ?? '').toLowerCase();
        if (UNSUPPORTED_TS.test(lang)) {
          throw new Error(`unsupported ts-like info string: ${info}`);
        }
        open = {
          char: match[1][0],
          length: match[1].length,
          ts: lang === 'ts' || lang === 'typescript',
          skip: previous === SKIP,
          lines: [],
        };
      }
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
