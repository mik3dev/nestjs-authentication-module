import { test } from 'node:test';
import assert from 'node:assert/strict';
import { changelogSection } from './release-notes.mjs';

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
