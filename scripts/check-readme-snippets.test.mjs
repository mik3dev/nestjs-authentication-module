import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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
      const r = await run(dir, '--out', 'out', 'a', 'b');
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
    const dir = tree({ 'x/b-c.md': ts('x();'), 'x-b/c.md': ts('y();') });
    try {
      const r = await run(dir, '--out', 'out', 'x', 'x-b');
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

  it('names outputs from the argument, not the cwd: same names from two cwds', async () => {
    const dir = tree({ 'skills/nestjs-auth/SKILL.md': ts('s();'), 'skills/nestjs-auth/references/issuer.md': ts('i();'), 'skills/one.md': ts('o();'), 'deep/er/.keep': '' });
    try {
      const want = ['nestjs-auth-SKILL-1.ts', 'nestjs-auth-references-issuer-1.ts', 'one-1.ts'];
      const a = await run(dir, '--out', join(dir, 'out-a'), 'skills/nestjs-auth', 'skills/one.md');
      assert.equal(a.status, 0, a.stderr);
      const b = await run(join(dir, 'deep', 'er'), '--out', join(dir, 'out-b'), '../../skills/nestjs-auth', join(dir, 'skills', 'one.md'));
      assert.equal(b.status, 0, b.stderr);
      assert.deepEqual(outputs(join(dir, 'out-a')), want);
      assert.deepEqual(outputs(join(dir, 'out-b')), want);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('follows a symlink to a .md file inside a directory argument', async () => {
    const dir = tree({ 'shared/real.md': ts('r();'), 'skill/SKILL.md': ts('s();') });
    try {
      symlinkSync(join(dir, 'shared', 'real.md'), join(dir, 'skill', 'linked.md'));
      const r = await run(dir, '--out', 'out', 'skill');
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(outputs(join(dir, 'out')), ['skill-SKILL-1.ts', 'skill-linked-1.ts']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails, one line, on a symlinked directory or a dangling .md symlink inside a directory argument', async () => {
    for (const kind of ['dir', 'dangling']) {
      const dir = tree({ 'shared/sub/x.md': ts('x();'), 'skill/SKILL.md': ts('s();') });
      try {
        if (kind === 'dir') symlinkSync(join(dir, 'shared', 'sub'), join(dir, 'skill', 'refs'));
        else symlinkSync(join(dir, 'nowhere.md'), join(dir, 'skill', 'gone.md'));
        const r = await run(dir, '--out', 'out', 'skill');
        assert.equal(r.status, 1, kind);
        assert.match(r.stderr, /symlink/, kind);
        assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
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

describe('check-readme-snippets README mode, end to end', () => {
  // README mode writes to <script dir>/../tests/readme-snippets/src, so run a copy of the script in a temp tree
  it('writes snippet-<n>.ts, removes stale snippets, keeps other files', async () => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const dir = mkdtempSync(join(tmpdir(), 'readme-mode-'));
    try {
      mkdirSync(join(dir, 'scripts'));
      copyFileSync(fileURLToPath(new URL('./check-readme-snippets.mjs', import.meta.url)), join(dir, 'scripts', 'check-readme-snippets.mjs'));
      const out = join(dir, 'tests', 'readme-snippets', 'src');
      mkdirSync(out, { recursive: true });
      writeFileSync(join(out, 'snippet-9.ts'), 'stale();\n');
      writeFileSync(join(out, 'keep.ts'), 'keep();\n');
      writeFileSync(join(dir, 'README.md'), ['# R', `${fence}ts`, 'a();', fence, `${fence}bash`, 'x', fence, `${fence}ts`, 'b();', fence].join('\n'));
      const r = spawnSync(process.execPath, [join(dir, 'scripts', 'check-readme-snippets.mjs'), 'README.md'], { cwd: dir, encoding: 'utf8' });
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.stdout.trim(), 'extracted 2 snippet(s) from README.md');
      assert.deepEqual(readdirSync(out).sort(), ['keep.ts', 'snippet-1.ts', 'snippet-2.ts']);
      assert.equal(readFileSync(join(out, 'snippet-1.ts'), 'utf8'), 'a();\n\nexport {};\n');
      assert.equal(readFileSync(join(out, 'snippet-2.ts'), 'utf8'), 'b();\n\nexport {};\n');
      writeFileSync(join(dir, 'README.md'), '# nothing\n');
      const empty = spawnSync(process.execPath, [join(dir, 'scripts', 'check-readme-snippets.mjs'), 'README.md'], { cwd: dir, encoding: 'utf8' });
      assert.equal(empty.status, 1);
      assert.equal(empty.stderr.trim(), 'check-readme-snippets: no ts snippets found');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
