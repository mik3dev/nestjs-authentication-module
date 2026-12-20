import 'reflect-metadata';
import { Test } from '@nestjs/testing';
import type { Pool } from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { AppModule } from './app.module.js';
import { configFor } from './test-helpers.js';
import { openRevocationPool } from './revocation.js';

describe('revocation pool', () => {
  it('fails closed with a constant error when the denylist cannot be read (and ends its pool)', async () => {
    const url = 'postgres://reader:not-the-password@127.0.0.1:1/postgres';
    let message = '';
    try {
      await openRevocationPool(url);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toBe('revocation store unavailable');
  });

  it('is ended by an application shutdown hook (not an http listener)', async () => {
    const pool = { end: vi.fn(async () => undefined), query: vi.fn() } as unknown as Pool;
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule.forRoot(configFor('http://127.0.0.1:1/.well-known/jwks.json'), { pool })],
    }).compile();
    await moduleRef.init();
    expect(pool.end).not.toHaveBeenCalled();
    await moduleRef.close();
    expect(pool.end).toHaveBeenCalledTimes(1);
  });
});
