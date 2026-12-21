import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GENERATED_MARKER, extractSnippets, readmeFiles } from './check-readme-snippets.mjs';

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

  it('throws on a ts fence indented 4+ spaces or a tab (it would be left unchecked)', () => {
    for (const indent of ['    ', '      ', '\t', '  \t']) {
      assert.throws(() => extractSnippets(`- item\n\n${indent}${fence}ts\n${indent}x();\n${indent}${fence}`), /indented ts fence/, JSON.stringify(indent));
    }
  });

  it('still ignores other indented fences', () => {
    assert.deepEqual(extractSnippets(`- item\n\n    ${fence}bash\n    pnpm x\n    ${fence}`), []);
  });
});

describe('check-readme-snippets CLI', () => {
  const run = async (...args) => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const script = fileURLToPath(new URL('./check-readme-snippets.mjs', import.meta.url));
    return spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });
  };

  it('prints a one-line usage without a file', async () => {
    const r = await run();
    assert.equal(r.status, 2);
    assert.equal(r.stderr.trim(), 'usage: check-readme-snippets.mjs <markdown file>');
  });

  it('prints one line, no stack, for a missing file', async () => {
    const r = await run('/nonexistent/README.md');
    assert.equal(r.status, 1);
    assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
    assert.match(r.stderr, /^check-readme-snippets: /);
    assert.doesNotMatch(r.stderr, /\n\s+at /);
  });
});

describe('readmeFiles (README mode output)', () => {
  it('is snippet-<n>.ts with the code and export {}, unchanged', () => {
    assert.deepEqual(readmeFiles([{ lang: 'ts', code: 'a();\n' }, { lang: 'ts', code: 'b();\n' }]), [
      { name: 'snippet-1.ts', content: 'a();\n\nexport {};\n' },
      { name: 'snippet-2.ts', content: 'b();\n\nexport {};\n' },
    ]);
  });
});

describe('check-readme-snippets multi-file mode (--out)', () => {
  const ts = code => `${fence}ts\n${code}\n${fence}\n`;
  const run = async (cwd, ...args) => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const script = fileURLToPath(new URL('./check-readme-snippets.mjs', import.meta.url));
    return spawnSync(process.execPath, [script, ...args], { cwd, encoding: 'utf8' });
  };
  const tree = files => {
    const dir = mkdtempSync(join(tmpdir(), 'snippets-'));
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(join(dir, rel, '..'), { recursive: true });
      writeFileSync(join(dir, rel), body);
    }
    return dir;
  };
  const outputs = dir => readdirSync(dir).sort();

  it('writes distinct names per source file', async () => {
    const dir = tree({ 'a/x.md': ts('a1();') + ts('a2();'), 'b/x.md': ts('b1();') });
    try {
      const r = await run(dir, '--out', 'out', 'a/x.md', 'b/x.md');
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(outputs(join(dir, 'out')), ['a-x-1.ts', 'a-x-2.ts', 'b-x-1.ts']);
      const first = readFileSync(join(dir, 'out', 'a-x-1.ts'), 'utf8');
      assert.ok(first.startsWith('a1();\n'), first);
      assert.ok(first.endsWith(`${GENERATED_MARKER}\n`), first);
      assert.match(readFileSync(join(dir, 'out', 'b-x-1.ts'), 'utf8'), /^b1\(\);/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('collects every .md under a directory argument, recursively', async () => {
    const dir = tree({ 'skill/SKILL.md': ts('s();'), 'skill/references/r.md': ts('r();'), 'skill/notes.txt': ts('no();') });
    try {
      const r = await run(dir, '--out', 'out', 'skill');
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(outputs(join(dir, 'out')), ['skill-SKILL-1.ts', 'skill-references-r-1.ts']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('--allow-empty lets a file with zero ts blocks pass', async () => {
    const dir = tree({ 'a.md': ts('a();'), 'empty.md': '# nothing\n' });
    try {
      const r = await run(dir, '--out', 'out', '--allow-empty', 'a.md', 'empty.md');
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(outputs(join(dir, 'out')), ['a-1.ts']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('without --allow-empty a file with zero ts blocks still fails with no ts snippets found', async () => {
    const dir = tree({ 'a.md': ts('a();'), 'empty.md': '# nothing\n' });
    try {
      const r = await run(dir, '--out', 'out', 'a.md', 'empty.md');
      assert.equal(r.status, 1);
      assert.match(r.stderr, /^check-readme-snippets: no ts snippets found/);
      assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('removes stale generated outputs and keeps other files in --out', async () => {
    const dir = tree({ 'a.md': ts('a();'), 'out/gone-1.ts': `old();\n${GENERATED_MARKER}\n`, 'out/keep.ts': 'keep();\n', 'out/hand-1.ts': 'mine();\n' });
    try {
      const r = await run(dir, '--out', 'out', 'a.md');
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(outputs(join(dir, 'out')), ['a-1.ts', 'hand-1.ts', 'keep.ts']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('refuses to overwrite a file it did not generate', async () => {
    const dir = tree({ 'a.md': ts('a();'), 'out/a-1.ts': 'mine();\n' });
    try {
      const r = await run(dir, '--out', 'out', 'a.md');
      assert.equal(r.status, 1);
      assert.match(r.stderr, /not generated/);
      assert.equal(readFileSync(join(dir, 'out', 'a-1.ts'), 'utf8'), 'mine();\n');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails on two sources that map to one output name', async () => {
    const dir = tree({ 'a/b-c.md': ts('x();'), 'a-b/c.md': ts('y();') });
    try {
      const r = await run(dir, '--out', 'out', 'a/b-c.md', 'a-b/c.md');
      assert.equal(r.status, 1);
      assert.match(r.stderr, /output name collision/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails, one line, on a missing path or a directory without markdown', async () => {
    const dir = tree({ 'empty/x.txt': 'x' });
    try {
      for (const target of ['missing', 'missing.md', 'empty']) {
        const r = await run(dir, '--out', 'out', '--allow-empty', target);
        assert.equal(r.status, 1, target);
        assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
        assert.doesNotMatch(r.stderr, /\n\s+at /);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('names the source file when a fence is broken', async () => {
    const dir = tree({ 'bad.md': `${fence}ts\nx();\n` });
    try {
      const r = await run(dir, '--out', 'out', 'bad.md');
      assert.equal(r.status, 1);
      assert.match(r.stderr, /bad\.md: unterminated code fence/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('prints usage (exit 2) for --out without files, a bad flag, or several files without --out', async () => {
    for (const args of [['--out', 'out'], ['--out'], ['--nope', 'a.md'], ['--allow-empty', 'a.md'], ['a.md', 'b.md']]) {
      const r = await run(tmpdir(), ...args);
      assert.equal(r.status, 2, args.join(' '));
      assert.match(r.stderr, /^usage: /);
    }
  });
});
