// /envelope and /password subpaths on Nest 12 (ESM). Needs Node >= 24.7.0 with OpenSSL >= 3.5.
import 'reflect-metadata';
import assert from 'node:assert/strict';
import * as nodeTest from 'node:test';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { realpathSync } from 'node:fs';
import * as common from '@nestjs/common';
import * as core from '@nestjs/core';
import * as auth from '@mik3dev/nestjs-auth';
import * as envelope from '@mik3dev/nestjs-auth/envelope';
import * as password from '@mik3dev/nestjs-auth/password';
import * as rawEnvelope from '@mik3dev/auth-envelope';
import * as rawPassword from '@mik3dev/auth-password';
import request from 'supertest';
import modules from '../fixtures/modules.cjs';

const own = createRequire(import.meta.url);
const entries = {
  envelope: import.meta.resolve('@mik3dev/nestjs-auth/envelope'),
  password: import.meta.resolve('@mik3dev/nestjs-auth/password'),
};
const real = (req, id) => realpathSync(req.resolve(id));

nodeTest.test('resolves the ESM subpath builds', () => {
  assert.match(entries.envelope, /envelope\.mjs$/);
  assert.match(entries.password, /password\.mjs$/);
});

nodeTest.test('subpaths resolve the consumer Nest 12 and its peers (no duplicate Nest)', () => {
  for (const url of Object.values(entries)) {
    const libRequire = createRequire(fileURLToPath(url));
    assert.equal(libRequire('@nestjs/core/package.json').version.split('.')[0], '12');
    for (const id of ['@nestjs/core/package.json', '@nestjs/common/package.json']) {
      assert.equal(real(libRequire, id), real(own, id));
    }
  }
  // The optional peers resolve from the library to the consumer's version. pnpm may give the
  // injected library its own copy of a workspace peer, so this compares versions, not paths.
  const version = (r, id) => r(`${id}/package.json`).version;
  const envRequire = createRequire(fileURLToPath(entries.envelope));
  assert.equal(version(envRequire, '@mik3dev/auth-envelope'), version(own, '@mik3dev/auth-envelope'));
  const pwRequire = createRequire(fileURLToPath(entries.password));
  assert.equal(version(pwRequire, '@mik3dev/auth-password'), version(own, '@mik3dev/auth-password'));
});

nodeTest.describe('EnvelopeModule + PasswordModule + issuer', () => {
  modules.registerModuleCases(nodeTest, {
    nest: { common, core },
    auth,
    envelope,
    password,
    rawEnvelope,
    rawPassword,
    request,
  });
});

nodeTest.describe('module edge cases', () => {
  modules.registerModuleEdgeCases(nodeTest, {
    nest: { common, core },
    envelope,
    password,
    rawEnvelope,
  });
});
