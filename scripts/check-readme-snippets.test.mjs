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
});
