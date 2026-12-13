import 'reflect-metadata';
import assert from 'node:assert/strict';
import * as nodeTest from 'node:test';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import * as common from '@nestjs/common';
import * as core from '@nestjs/core';
import * as auth from '@mik3dev/nestjs-auth';
import fixture from '../fixtures/app.cjs';
import cases from '../fixtures/cases.cjs';
import request from 'supertest';

const resolved = import.meta.resolve('@mik3dev/nestjs-auth');

nodeTest.test('resolves the ESM build', () => {
  assert.match(resolved, /index\.mjs$/);
});

nodeTest.test('library sees the consumer Nest 12 (no duplicate Nest)', () => {
  const libRequire = createRequire(fileURLToPath(resolved));
  assert.equal(libRequire('@nestjs/core/package.json').version.split('.')[0], '12');
});

cases.registerCases(nodeTest, { buildApp: fixture.buildApp, nest: { common, core }, auth, request });
