import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { extractSnippets } from './check-readme-snippets.mjs';

const fence = '```';

describe('extractSnippets', () => {
  it('returns ts blocks only', () => {
    const md = ['# T', `${fence}ts`, 'const a = 1;', fence, `${fence}bash`, 'pnpm add x', fence, `${fence}ts`, 'const b = 2;', fence].join('\n');
    assert.deepEqual(extractSnippets(md), [
      { lang: 'ts', code: 'const a = 1;\n' },
      { lang: 'ts', code: 'const b = 2;\n' },
    ]);
  });

  it('skips a block preceded by the skip marker', () => {
    const md = [`<!-- snippet:skip -->`, `${fence}ts`, 'broken(', fence, '', `${fence}ts`, 'ok();', fence].join('\n');
    assert.deepEqual(extractSnippets(md), [{ lang: 'ts', code: 'ok();\n' }]);
  });

  it('throws on an unterminated fence', () => {
    assert.throws(() => extractSnippets(`${fence}ts\nconst a = 1;\n`), /unterminated code fence/);
  });

  it('accepts attributes on the info string', () => {
    const md = `${fence}ts title="a.ts"\nconst a = 1;\n${fence}`;
    assert.deepEqual(extractSnippets(md), [{ lang: 'ts', code: 'const a = 1;\n' }]);
  });

  it('accepts typescript and any case', () => {
    const md = [`${fence}typescript`, 'a();', fence, `${fence}TS`, 'b();', fence].join('\n');
    assert.deepEqual(extractSnippets(md).map(s => s.code), ['a();\n', 'b();\n']);
  });

  it('keeps a shorter fence inside a longer one as content', () => {
    const md = ['````ts', 'const s = `x`;', fence, 'still();', '````', `${fence}ts`, 'next();', fence].join('\n');
    assert.deepEqual(extractSnippets(md).map(s => s.code), ['const s = `x`;\n```\nstill();\n', 'next();\n']);
  });

  it('handles tilde fences and does not close them with backticks', () => {
    const md = ['~~~ts', 'a();', fence, 'b();', '~~~'].join('\n');
    assert.deepEqual(extractSnippets(md).map(s => s.code), ['a();\n```\nb();\n']);
  });

  it('handles CRLF line endings', () => {
    const md = `<!-- snippet:skip -->\r\n${fence}ts\r\nx(\r\n${fence}\r\n${fence}ts\r\ny();\r\n${fence}\r\n`;
    assert.deepEqual(extractSnippets(md), [{ lang: 'ts', code: 'y();\n' }]);
  });

  it('rejects ts-like info strings it cannot typecheck', () => {
    for (const info of ['tsx', 'mts', 'cts', 'ts{1}', 'typescript{1}']) {
      assert.throws(() => extractSnippets(`${fence}${info}\nx\n${fence}`), /unsupported ts-like info string/);
    }
  });

  it('ignores other languages', () => {
    assert.deepEqual(extractSnippets(`${fence}js\nx\n${fence}\n${fence}\ny\n${fence}`), []);
  });

  it('lets non-TypeScript languages that merely start with ts pass as non-ts', () => {
    for (const info of ['tsconfig', 'tsv', 'typescript2']) {
      assert.deepEqual(extractSnippets(`${fence}${info}\nx\n${fence}`), []);
    }
  });
});
