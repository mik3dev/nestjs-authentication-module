'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createPasswordHasher, generatePassphrase } = require('@mik3dev/auth-password');

test('CJS: hash, verify, needsRehash, passphrase', async () => {
  const hasher = createPasswordHasher();
  const hash = await hasher.hash('correct horse battery staple');
  assert.equal(await hasher.verify(hash, 'correct horse battery staple'), true);
  assert.equal(await hasher.verify(hash, 'wrong password'), false);
  assert.equal(hasher.needsRehash(hash), false);
  const words = generatePassphrase({ separator: ' ' }).split(' ');
  assert.equal(words.length, 6);
  for (const w of words) assert.match(w, /^[a-z]+(?:-[a-z]+)*$/);
});
