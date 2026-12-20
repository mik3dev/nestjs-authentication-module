'use strict';
// /envelope and /password subpaths on Nest 11 (CommonJS). Needs Node >= 24.7.0 with OpenSSL >= 3.5.
require('reflect-metadata');
const assert = require('node:assert/strict');
const nodeTest = require('node:test');
const { realpathSync } = require('node:fs');
const { createRequire } = require('node:module');
const { registerModuleCases, registerModuleEdgeCases } = require('../fixtures/modules.cjs');

const auth = require('@mik3dev/nestjs-auth');
const envelope = require('@mik3dev/nestjs-auth/envelope');
const password = require('@mik3dev/nestjs-auth/password');
const nest = { common: require('@nestjs/common'), core: require('@nestjs/core') };

const real = (req, id) => realpathSync(req.resolve(id));

nodeTest.test('resolves the CommonJS subpath builds', () => {
  assert.match(require.resolve('@mik3dev/nestjs-auth/envelope'), /envelope\.cjs$/);
  assert.match(require.resolve('@mik3dev/nestjs-auth/password'), /password\.cjs$/);
});

nodeTest.test('subpaths resolve the consumer Nest 11 and its peers (no duplicate Nest)', () => {
  for (const entry of ['@mik3dev/nestjs-auth/envelope', '@mik3dev/nestjs-auth/password']) {
    const libRequire = createRequire(require.resolve(entry));
    assert.equal(libRequire('@nestjs/core/package.json').version.split('.')[0], '11');
    for (const id of ['@nestjs/core/package.json', '@nestjs/common/package.json']) {
      assert.equal(real(libRequire, id), real(require, id));
    }
  }
  // The optional peers resolve from the library to the consumer's version. pnpm may give the
  // injected library its own copy of a workspace peer, so this compares versions, not paths.
  const version = (r, id) => r(`${id}/package.json`).version;
  const envRequire = createRequire(require.resolve('@mik3dev/nestjs-auth/envelope'));
  assert.equal(version(envRequire, '@mik3dev/auth-envelope'), version(require, '@mik3dev/auth-envelope'));
  const pwRequire = createRequire(require.resolve('@mik3dev/nestjs-auth/password'));
  assert.equal(version(pwRequire, '@mik3dev/auth-password'), version(require, '@mik3dev/auth-password'));
});

nodeTest.describe('EnvelopeModule + PasswordModule + issuer', () => {
  registerModuleCases(nodeTest, {
    nest,
    auth,
    envelope,
    password,
    rawEnvelope: require('@mik3dev/auth-envelope'),
    rawPassword: require('@mik3dev/auth-password'),
    request: require('supertest'),
  });
});

nodeTest.describe('module edge cases', () => {
  registerModuleEdgeCases(nodeTest, {
    nest,
    envelope,
    password,
    rawEnvelope: require('@mik3dev/auth-envelope'),
  });
});
