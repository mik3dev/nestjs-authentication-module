import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkSkillDir } from './check-skills.mjs';

const GOOD = (name = 'demo') =>
  `---\nname: ${name}\ndescription: "Use when doing demo things."\n---\n\n# Demo\n\nSee [issuer](references/issuer.md).\n`;

/** Builds a skill dir `demo` under a temp root; returns its path. */
function fixture({ skill = GOOD(), refs = { 'issuer.md': '# Issuer\n' }, name = 'demo' } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'skills-'));
  const dir = join(root, name);
  mkdirSync(dir);
  if (skill !== null) writeFileSync(join(dir, 'SKILL.md'), skill);
  if (refs) {
    mkdirSync(join(dir, 'references'));
    for (const [f, c] of Object.entries(refs)) writeFileSync(join(dir, 'references', f), c);
  }
  return { dir, root };
}

function errorsFor(opts) {
  const { dir, root } = fixture(opts);
  try {
    return checkSkillDir(dir);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('a valid skill has no errors', () => {
  assert.deepEqual(errorsFor({}), []);
});

test('a plain (unquoted) description is accepted', () => {
  assert.deepEqual(errorsFor({ skill: '---\nname: demo\ndescription: Use when demo.\n---\n\nSee [i](references/issuer.md)\n' }), []);
});

test('a skill without references/ is fine when SKILL.md links none', () => {
  assert.deepEqual(errorsFor({ skill: '---\nname: demo\ndescription: d\n---\n\nbody\n', refs: null }), []);
});

test('missing SKILL.md is an error', () => {
  assert.ok(errorsFor({ skill: null }).length > 0);
});

test('no frontmatter is an error', () => {
  assert.ok(errorsFor({ skill: '# Demo\n\n[i](references/issuer.md)\n' }).length > 0);
});

test('unclosed frontmatter is an error', () => {
  assert.ok(errorsFor({ skill: '---\nname: demo\ndescription: d\n\n[i](references/issuer.md)\n' }).length > 0);
});

test('name differing from the directory is an error', () => {
  assert.ok(errorsFor({ skill: GOOD('other') }).length > 0);
});

test('empty or missing description is an error', () => {
  assert.ok(errorsFor({ skill: '---\nname: demo\ndescription: ""\n---\n\n[i](references/issuer.md)\n' }).length > 0);
  assert.ok(errorsFor({ skill: '---\nname: demo\n---\n\n[i](references/issuer.md)\n' }).length > 0);
});

test('description over 1024 chars is an error, 1024 is fine', () => {
  const mk = (n) => `---\nname: demo\ndescription: ${'a'.repeat(n)}\n---\n\n[i](references/issuer.md)\n`;
  assert.ok(errorsFor({ skill: mk(1025) }).length > 0);
  assert.deepEqual(errorsFor({ skill: mk(1024) }), []);
});

test('SKILL.md over 150 lines is an error, 150 is fine', () => {
  const head = '---\nname: demo\ndescription: d\n---\n[i](references/issuer.md)\n';
  const pad = (total) => head + 'x\n'.repeat(total - head.split('\n').length + 1);
  assert.equal(pad(150).replace(/\n$/, '').split('\n').length, 150);
  assert.deepEqual(errorsFor({ skill: pad(150) }), []);
  assert.ok(errorsFor({ skill: pad(151) }).length > 0);
});

test('a link to a missing reference is an error', () => {
  assert.ok(errorsFor({ skill: GOOD() + '\n[x](references/missing.md)\n' }).length > 0);
});

test('a reference file not linked from SKILL.md is an error', () => {
  assert.ok(errorsFor({ refs: { 'issuer.md': '#', 'orphan.md': '#' } }).length > 0);
});

test('errors never echo file contents', () => {
  const secret = 'SUPERSECRETVALUE';
  const errs = errorsFor({ skill: `---\nname: demo\ndescription: ${'a'.repeat(1030)}${secret}\n---\n\n[i](references/${secret}.md)\n` });
  assert.ok(errs.length > 0);
  assert.ok(errs.every((e) => !e.includes(secret)), errs.join('|'));
});
