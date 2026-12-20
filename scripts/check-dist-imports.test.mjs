import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const script = join(dirname(fileURLToPath(import.meta.url)), 'check-dist-imports.mjs');
const dirs = [];
after(() => dirs.forEach(dir => rmSync(dir, { recursive: true, force: true })));

const entryExports = name => ({
  import: { default: `./dist/${name}.mjs` },
  require: { default: `./dist/${name}.cjs` },
});

// files: { 'index.mjs': code, ... } relative to dist/. Entries index, envelope and password are declared.
const run = (files, exportsOverride, pkgOverride = {}) => {
  const dir = mkdtempSync(join(tmpdir(), 'dist-imports-'));
  dirs.push(dir);
  const pkg = {
    name: 'fake',
    dependencies: { dep: '1.0.0' },
    peerDependencies: {
      '@mik3dev/auth-envelope': '*',
      '@mik3dev/auth-password': '*',
      '@nestjs/websockets': '*',
    },
    peerDependenciesMeta: {
      '@mik3dev/auth-envelope': { optional: true },
      '@mik3dev/auth-password': { optional: true },
      '@nestjs/websockets': { optional: true },
    },
    'x-dist-import-owners': {
      envelope: '@mik3dev/auth-envelope',
      password: '@mik3dev/auth-password',
    },
    exports: exportsOverride ?? {
      '.': entryExports('index'),
      './envelope': entryExports('envelope'),
      './password': entryExports('password'),
      './package.json': './package.json',
    },
    ...pkgOverride,
  };
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg));
  const all = { 'index.mjs': '', 'index.cjs': '', 'envelope.mjs': '', 'envelope.cjs': '', 'password.mjs': '', 'password.cjs': '', ...files };
  for (const [name, code] of Object.entries(all)) {
    mkdirSync(dirname(join(dir, 'dist', name)), { recursive: true });
    writeFileSync(join(dir, 'dist', name), code);
  }
  const result = spawnSync(process.execPath, [script, dir], { encoding: 'utf8' });
  return { status: result.status, out: result.stdout + result.stderr };
};

describe('check-dist-imports', () => {
  it('passes with only declared imports', () => {
    const r = run({ 'index.mjs': 'import x from "dep";' });
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /dist imports: all declared/);
  });

  it('rejects a static optional-peer import from index and names the file', () => {
    const r = run({ 'index.mjs': 'import { a } from "@mik3dev/auth-envelope";' });
    assert.equal(r.status, 1);
    assert.match(r.out, /index\.mjs/);
    assert.match(r.out, /\(entry index\)/);
  });

  it('allows the owning entry to import its peer statically', () => {
    const r = run({
      'envelope.mjs': 'import { a } from "@mik3dev/auth-envelope";',
      'envelope.cjs': 'const a = require("@mik3dev/auth-envelope");',
    });
    assert.equal(r.status, 0, r.out);
  });

  it('rejects the password entry importing the envelope peer', () => {
    const r = run({ 'password.mjs': 'import { a } from "@mik3dev/auth-envelope";' });
    assert.equal(r.status, 1);
    assert.match(r.out, /password\.mjs/);
  });

  it('follows a shared chunk reached from index', () => {
    const r = run({
      'index.mjs': 'import "./chunk-x.mjs";',
      'chunk-x.mjs': 'import { p } from "@mik3dev/auth-password";',
    });
    assert.equal(r.status, 1);
    assert.match(r.out, /chunk-x\.mjs/);
  });

  it('follows a cjs shared chunk reached from index', () => {
    const r = run({
      'index.cjs': 'require("./chunk-x.cjs");',
      'chunk-x.cjs': 'require("@mik3dev/auth-password");',
    });
    assert.equal(r.status, 1);
  });

  it('checks a chunk shared by index and an owner under both entries', () => {
    const r = run({
      'index.mjs': 'import "./chunk-x.mjs";',
      'envelope.mjs': 'import "./chunk-x.mjs";',
      'chunk-x.mjs': 'import { a } from "@mik3dev/auth-envelope";',
    });
    assert.equal(r.status, 1);
  });

  it('allows an owner-only chunk to import the peer statically', () => {
    const r = run({
      'envelope.mjs': 'import "./chunk-e.mjs";',
      'chunk-e.mjs': 'import { a } from "@mik3dev/auth-envelope";',
    });
    assert.equal(r.status, 0, r.out);
  });

  it('terminates on circular relative imports', () => {
    const r = run({
      'index.mjs': 'import "./chunk-a.mjs";',
      'chunk-a.mjs': 'import "./chunk-b.mjs";',
      'chunk-b.mjs': 'import "./chunk-a.mjs";',
    });
    assert.equal(r.status, 0, r.out);
  });

  it('rejects an undeclared bare import', () => {
    const r = run({ 'index.mjs': 'import x from "left-pad";' });
    assert.equal(r.status, 1);
    assert.match(r.out, /left-pad/);
  });

  it('allows a non-owned optional peer through dynamic import() from index', () => {
    const r = run({ 'index.mjs': 'const m = await import("@nestjs/websockets");' });
    assert.equal(r.status, 0, r.out);
  });

  it('rejects a non-owned optional peer imported statically', () => {
    const r = run({ 'index.cjs': 'const m = require("@nestjs/websockets");' });
    assert.equal(r.status, 1);
    assert.match(r.out, /dynamic import\(\) only/);
  });

  it('rejects an owned peer outside its entry even as a dynamic import()', () => {
    for (const [file, code] of [
      ['index.mjs', 'const m = await import("@mik3dev/auth-envelope");'],
      ['password.cjs', 'const m = import("@mik3dev/auth-envelope");'],
      ['envelope.mjs', 'const m = await import("@mik3dev/auth-password");'],
    ]) {
      const r = run({ [file]: code });
      assert.equal(r.status, 1, `${file}: ${r.out}`);
      assert.match(r.out, /owned by entry/);
    }
  });

  it('allows the owning entry a dynamic import() of its peer', () => {
    const r = run({ 'envelope.mjs': 'const m = await import("@mik3dev/auth-envelope");' });
    assert.equal(r.status, 0, r.out);
  });

  it('reads the owner map from package.json (no map: every optional peer is dynamic-only)', () => {
    const r = run(
      { 'envelope.mjs': 'import { a } from "@mik3dev/auth-envelope";' },
      undefined,
      { 'x-dist-import-owners': undefined },
    );
    assert.equal(r.status, 1);
    const ok = run(
      { 'index.mjs': 'import { a } from "@mik3dev/auth-envelope";' },
      undefined,
      { 'x-dist-import-owners': { index: '@mik3dev/auth-envelope' } },
    );
    assert.equal(ok.status, 0, ok.out);
  });

  for (const owners of [[], 'envelope', { envelope: 'left-pad' }, { envelope: 'dep' }, { envelope: 1 }]) {
    it(`rejects an invalid owner map ${JSON.stringify(owners)}`, () => {
      const r = run({}, undefined, { 'x-dist-import-owners': owners });
      assert.equal(r.status, 1);
      assert.match(r.out, /x-dist-import-owners/);
    });
  }

  for (const code of [
    'const m = await import(name);',
    'const m = await import (name);',
    'const m = require(name);',
    'const m = require(`x`);',
    'const r = createRequire(import.meta.url); r("left-pad");',
    'const r = require; r("left-pad");',
    'call(require, "left-pad");',
    'require.call(null, "left-pad");',
    'module.require(name);',
    'process.mainModule.require(name);',
    'x.require (`left-pad`);',
    'eval("require")("left-pad");',
    'const m = eval ("import(\'left-pad\')");',
    'new Function("return require")()("left-pad");',
    'Function("return import(\'left-pad\')")();',
  ]) {
    it(`rejects a specifier it cannot check statically: ${code}`, () => {
      const r = run({ 'index.cjs': code });
      assert.equal(r.status, 1, r.out);
      assert.match(r.out, /cannot be checked statically/);
    });
  }

  it('does not flag literal member requires or words that only look like require/import/eval', () => {
    const r = run({
      'index.cjs':
        'x.require("dep"); obj.import(b); myrequire(c); isFunction(d); medieval(e); $eval(f); ' +
        'const words = `require\nimport\neval\nFunction\n`; require("dep");',
    });
    assert.equal(r.status, 0, r.out);
  });

  it('rejects a template-literal specifier', () => {
    const r = run({ 'index.mjs': 'await import(`${x}`);' });
    assert.equal(r.status, 1);
    assert.match(r.out, /cannot be checked statically/);
  });

  it('checks an exports target in a dist subdirectory', () => {
    const r = run(
      { 'sub/x.mjs': 'import x from "left-pad";' },
      { '.': { import: { default: './dist/sub/x.mjs' } } },
    );
    assert.equal(r.status, 1);
    assert.match(r.out, /left-pad/);
    assert.match(r.out, /sub[\\/]x\.mjs/);
  });

  it('reports a missing relative import', () => {
    const r = run({ 'index.mjs': 'import "./chunk-gone.mjs";' });
    assert.equal(r.status, 1);
    assert.match(r.out, /index\.mjs: missing relative import \.\/chunk-gone\.mjs/);
  });

  it('reports a relative import escaping dist', () => {
    const r = run({ 'index.mjs': 'import "../package.json";' });
    assert.equal(r.status, 1);
  });

  it('falls back to dist/index.mjs and index.cjs when exports has no dist targets', () => {
    const r = run(
      { 'index.mjs': 'import x from "left-pad";', 'index.cjs': '' },
      { './package.json': './package.json' },
    );
    assert.equal(r.status, 1);
    assert.match(r.out, /left-pad/);
  });

  it('ignores ./package.json in exports', () => {
    const r = run({ 'index.mjs': 'import x from "dep";' }, {
      '.': entryExports('index'),
      './package.json': './package.json',
    });
    assert.equal(r.status, 0, r.out);
  });
});
