'use strict';
require('reflect-metadata');
const assert = require('node:assert/strict');
const nodeTest = require('node:test');
const { createRequire } = require('node:module');
const { buildApp } = require('../fixtures/app.cjs');
const { registerCases } = require('../fixtures/cases.cjs');

const auth = require('@mik3dev/nestjs-auth');
const nest = { common: require('@nestjs/common'), core: require('@nestjs/core') };

nodeTest.test('resolves the CommonJS build', () => {
  assert.match(require.resolve('@mik3dev/nestjs-auth'), /index\.cjs$/);
});

nodeTest.test('library sees the consumer Nest 11 (no duplicate Nest)', () => {
  const libRequire = createRequire(require.resolve('@mik3dev/nestjs-auth'));
  assert.equal(libRequire('@nestjs/core/package.json').version.split('.')[0], '11');
});

registerCases(nodeTest, { buildApp, nest, auth, request: require('supertest') });
