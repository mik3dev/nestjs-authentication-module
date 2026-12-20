import 'reflect-metadata';
import assert from 'node:assert/strict';
import * as nodeTest from 'node:test';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { realpathSync } from 'node:fs';
import * as common from '@nestjs/common';
import * as core from '@nestjs/core';
import * as auth from '@mik3dev/nestjs-auth';
import fixture from '../fixtures/app.cjs';
import cases from '../fixtures/cases.cjs';
import ws from '../fixtures/ws.cjs';
import * as websockets from '@nestjs/websockets';
import * as rxjs from 'rxjs';
import request from 'supertest';

const resolved = import.meta.resolve('@mik3dev/nestjs-auth');

nodeTest.test('resolves the ESM build', () => {
  assert.match(resolved, /index\.mjs$/);
});

nodeTest.test('library sees the consumer Nest 12 (no duplicate Nest)', () => {
  const libRequire = createRequire(fileURLToPath(resolved));
  assert.equal(libRequire('@nestjs/core/package.json').version.split('.')[0], '12');
});

nodeTest.test('library resolves the same @nestjs/core instance as the consumer', () => {
  const libRequire = createRequire(fileURLToPath(resolved));
  const own = createRequire(import.meta.url);
  assert.equal(
    realpathSync(libRequire.resolve('@nestjs/core/package.json')),
    realpathSync(own.resolve('@nestjs/core/package.json')),
  );
});

nodeTest.test('optional peers are absent: the root entry runs without them', () => {
  // This app proves the root entry needs neither optional peer (Node 22.12.0 floor run).
  const libRequire = createRequire(fileURLToPath(resolved));
  for (const id of ['@mik3dev/auth-envelope', '@mik3dev/auth-password']) {
    assert.throws(() => libRequire.resolve(id), { code: 'MODULE_NOT_FOUND' });
  }
});

cases.registerCases(nodeTest, { buildApp: fixture.buildApp, nest: { common, core }, auth, request });

nodeTest.describe('socket.io', () => {
  ws.registerWsCases(nodeTest, { common, core, websockets, rxjs, auth, globalGuardCoversGateways: true });
});
