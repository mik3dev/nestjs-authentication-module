'use strict';
require('reflect-metadata');
const assert = require('node:assert/strict');
const nodeTest = require('node:test');
const { createRequire } = require('node:module');
const { buildApp } = require('../fixtures/app.cjs');
const { registerCases } = require('../fixtures/cases.cjs');
const { registerWsCases } = require('../fixtures/ws.cjs');

const auth = require('@mik3dev/nestjs-auth');
const nest = { common: require('@nestjs/common'), core: require('@nestjs/core') };

nodeTest.test('resolves the CommonJS build', () => {
  assert.match(require.resolve('@mik3dev/nestjs-auth'), /index\.cjs$/);
});

nodeTest.test('library sees the consumer Nest 11 (no duplicate Nest)', () => {
  const libRequire = createRequire(require.resolve('@mik3dev/nestjs-auth'));
  assert.equal(libRequire('@nestjs/core/package.json').version.split('.')[0], '11');
});

nodeTest.test('library resolves the same @nestjs/core instance as the consumer', () => {
  const { realpathSync } = require('node:fs');
  const libRequire = createRequire(require.resolve('@mik3dev/nestjs-auth'));
  assert.equal(
    realpathSync(libRequire.resolve('@nestjs/core/package.json')),
    realpathSync(require.resolve('@nestjs/core/package.json')),
  );
});

nodeTest.test('optional peers are absent: the root entry runs without them', () => {
  // This app proves the root entry needs neither optional peer (Node 22.12.0 floor run).
  const libRequire = createRequire(require.resolve('@mik3dev/nestjs-auth'));
  for (const id of ['@mik3dev/auth-envelope', '@mik3dev/auth-password']) {
    assert.throws(() => libRequire.resolve(id), { code: 'MODULE_NOT_FOUND' });
  }
});

registerCases(nodeTest, { buildApp, nest, auth, request: require('supertest') });

nodeTest.describe('socket.io', () => {
  registerWsCases(nodeTest, {
    ...nest,
    websockets: require('@nestjs/websockets'),
    rxjs: require('rxjs'),
    auth,
    globalGuardCoversGateways: false,
  });
});
