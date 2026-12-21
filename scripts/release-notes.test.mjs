import { test } from 'node:test';
import assert from 'node:assert/strict';
import { changelogSection, combinedNotes } from './release-notes.mjs';

const CHANGELOG = `# @mik3dev/nestjs-auth

## 1.0.0-alpha.2

### Patch Changes

- fix b

## 1.0.0-alpha.1

### Minor Changes

- feat a
`;

test('changelogSection returns the body of the version section', () => {
  assert.equal(changelogSection(CHANGELOG, '1.0.0-alpha.2'), '### Patch Changes\n\n- fix b');
  assert.equal(changelogSection(CHANGELOG, '1.0.0-alpha.1'), '### Minor Changes\n\n- feat a');
});

test('changelogSection throws when the version has no section', () => {
  assert.throws(() => changelogSection(CHANGELOG, '1.0.0-alpha.3'), /no CHANGELOG section/);
  assert.throws(() => changelogSection(CHANGELOG, '1.0.0-alpha'), /no CHANGELOG section/);
});

const log = (name, body) => `# ${name}\n\n## 1.0.0-alpha.2\n\n${body}\n\n## 1.0.0-alpha.1\n\n- old\n`;
const ORDER = ['@mik3dev/auth-crypto', '@mik3dev/auth-password', '@mik3dev/auth-envelope', '@mik3dev/nestjs-auth'];

test('combinedNotes puts every package section under its own heading, in the given order', () => {
  const entries = ORDER.map((name) => ({ text: log(name, `- change in ${name}`) }));
  const notes = combinedNotes(entries, '1.0.0-alpha.2');
  const headings = notes.split('\n').filter((l) => l.startsWith('## '));
  assert.deepEqual(headings, ORDER.map((n) => `## ${n}`));
  assert.match(notes, /- change in @mik3dev\/auth-envelope/);
  assert.doesNotMatch(notes, /- old/);
});

test('combinedNotes keeps a dependency-only section', () => {
  const entries = ORDER.map((name) => ({ text: log(name, '### Patch Changes\n\n- Updated dependencies') }));
  assert.equal(combinedNotes(entries, '1.0.0-alpha.2').split('\n').filter((l) => l.startsWith('## ')).length, 4);
});

test('combinedNotes throws when a package has no section or no title', () => {
  const ok = (name) => ({ text: log(name, '- x') });
  assert.throws(() => combinedNotes([ok(ORDER[0]), { text: '# @mik3dev/auth-password\n\n## 0.1.0\n\n- x\n' }], '1.0.0-alpha.2'), /no CHANGELOG section/);
  assert.throws(() => combinedNotes([{ text: '## 1.0.0-alpha.2\n\n- x\n' }], '1.0.0-alpha.2'), /no package title/);
});

test('combinedNotes never lets changelog text break out of its package heading', () => {
  const entries = [{ text: log('@mik3dev/auth-crypto', 'text') }];
  assert.equal(combinedNotes(entries, '1.0.0-alpha.2'), '## @mik3dev/auth-crypto\n\ntext');
});
