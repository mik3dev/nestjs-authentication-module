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
const run = files => {
  const dir = mkdtempSync(join(tmpdir(), 'dist-imports-'));
  dirs.push(dir);
  const pkg = {
    name: 'fake',
    dependencies: { dep: '1.0.0' },
    peerDependencies: { '@mik3dev/auth-envelope': '*', '@mik3dev/auth-password': '*' },
    peerDependenciesMeta: {
      '@mik3dev/auth-envelope': { optional: true },
      '@mik3dev/auth-password': { optional: true },
    },
    exports: {
      '.': entryExports('index'),
      './envelope': entryExports('envelope'),
      './password': entryExports('password'),
      './package.json': './package.json',
    },
  };
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg));
  const all = { 'index.mjs': '', 'index.cjs': '', 'envelope.mjs': '', 'envelope.cjs': '', 'password.mjs': '', 'password.cjs': '', ...files };
  for (const [name, code] of Object.entries(all)) {
    mkdirSync(join(dir, 'dist'), { recursive: true });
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

  it('allows an optional peer through dynamic import() from index', () => {
    const r = run({ 'index.mjs': 'const m = await import("@mik3dev/auth-envelope");' });
    assert.equal(r.status, 0, r.out);
  });

  it('rejects a template-literal specifier', () => {
    const r = run({ 'index.mjs': 'await import(`${x}`);' });
    assert.equal(r.status, 1);
    assert.match(r.out, /template-literal/);
  });
});
