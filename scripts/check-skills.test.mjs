import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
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

test('a valid CRLF skill has no errors', () => {
  assert.deepEqual(errorsFor({ skill: GOOD().replace(/\n/g, '\r\n') }), []);
});

test('link targets with a .. segment are errors even when the file exists', () => {
  const errs = errorsFor({ skill: GOOD() + '\n[x](references/../SKILL.md)\n' });
  assert.ok(errs.length > 0);
});

test('absolute link targets are errors', () => {
  assert.ok(errorsFor({ skill: GOOD() + '\n[x](/etc/hosts)\n' }).length > 0);
});

test('external and anchor links are fine', () => {
  assert.deepEqual(errorsFor({ skill: GOOD() + '\n[x](https://example.com/a) [y](#top)\n' }), []);
});

test('links inside fenced code blocks are ignored', () => {
  const fenced = GOOD() + '\n```md\n[x](references/missing.md)\n[y](/abs)\n```\n';
  assert.deepEqual(errorsFor({ skill: fenced }), []);
});

test('extra frontmatter keys are errors naming the key, not the value', () => {
  const errs = errorsFor({ skill: '---\nname: demo\ndescription: d\nlicense: SECRETVAL\n---\n\n[i](references/issuer.md)\n' });
  assert.ok(errs.some((e) => e.includes('license')));
  assert.ok(errs.every((e) => !e.includes('SECRETVAL')));
});

test('folded, literal and multiline descriptions are errors', () => {
  const tail = '---\n\n[i](references/issuer.md)\n';
  for (const fm of [
    'name: demo\ndescription: >\n  folded text\n',
    'name: demo\ndescription: |-\n  literal text\n',
    'name: demo\ndescription:\n  indented text\n',
    'name: demo\ndescription: first line\n  second line\n',
  ]) {
    const errs = errorsFor({ skill: `---\n${fm}${tail}` });
    assert.ok(errs.some((e) => e.includes('single line')), fm);
    assert.ok(errs.every((e) => !e.includes('folded text') && !e.includes('second line')), fm);
  }
});

const fm = (body) => `---\n${body}---\n\n[i](references/issuer.md)\n`;
const SECRETS = ['SECRETVAL', 'use: when', 'x #y'];

test('a duplicate frontmatter key is an error naming the key only', () => {
  const errs = errorsFor({ skill: fm('name: demo\nname: demo\ndescription: SECRETVAL\n') });
  assert.ok(errs.some((e) => e.includes('duplicate') && e.includes('name')), errs.join('|'));
  assert.ok(errs.every((e) => !e.includes('SECRETVAL')));
});

test('unquoted values the skills CLI rejects are errors', () => {
  for (const body of [
    'name: demo\ndescription: use: when x\n',
    'name: demo\ndescription: SECRETVAL x #y\n',
    ...['[', ']', '{', '}', '&', '*', '!', '|', '>', "'", '"', '%', '@', '`'].map(
      (c) => `name: demo\ndescription: ${c}SECRETVAL\n`,
    ),
  ]) {
    const errs = errorsFor({ skill: fm(body) });
    assert.ok(errs.length > 0, body);
    assert.ok(errs.every((e) => !SECRETS.some((v) => e.includes(v))), errs.join('|'));
  }
});

test('a quoted value must end at its closing quote', () => {
  for (const body of [
    'name: demo\ndescription: "a" SECRETVAL\n',
    "name: demo\ndescription: 'a' SECRETVAL\n",
    'name: demo\ndescription: "SECRETVAL\n',
    'name: demo\ndescription: "a \\" SECRETVAL\n',
    "name: demo\ndescription: 'it''s' SECRETVAL\n",
  ]) {
    const errs = errorsFor({ skill: fm(body) });
    assert.ok(errs.length > 0, body);
    assert.ok(errs.every((e) => !e.includes('SECRETVAL')), errs.join('|'));
  }
});

test('quoted values may contain ": ", " #" and escaped quotes', () => {
  for (const body of [
    'name: demo\ndescription: "Use when: setting up auth #1"\n',
    "name: demo\ndescription: 'Use when: it''s auth'\n",
    'name: demo\ndescription: "say \\"hi\\": now"\n',
    'name: "demo"\ndescription: d\n',
  ]) {
    assert.deepEqual(errorsFor({ skill: fm(body) }), [], body);
  }
});

test('a single-quoted value unescapes doubled quotes', () => {
  // name must equal the directory after unescaping
  assert.deepEqual(errorsFor({ name: "it's", skill: fm("name: 'it''s'\ndescription: d\n"), refs: { 'issuer.md': '#' } }), []);
});

test('the real skills/nestjs-auth tree has no errors', () => {
  const dir = fileURLToPath(new URL('../skills/nestjs-auth', import.meta.url));
  assert.deepEqual(checkSkillDir(dir), []);
});
