import 'reflect-metadata';
import { Inject, Injectable, Module } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { MemoryRefreshTokenStore, MemoryTokenRevocationStore } from '@mik3dev/nestjs-auth';
import { describe, expect, it } from 'vitest';
import type { AuthServerConfig } from '../config.js';
import { REFRESH_TOKEN_STORE, REVOCATION_STORE } from '../storage/tokens.js';
import { PgRefreshTokenStore } from '../storage/pg/pg-refresh-token.store.js';
import { PgTokenRevocationStore } from '../storage/pg/pg-token-revocation.store.js';
import { usePgTestDb } from '../storage/pg/pg-test-db.js';
import { PgUsersRepository } from '../storage/pg/pg-users.repository.js';
import { StorageModule } from '../storage/storage.module.js';
import { MemoryUsersRepository } from './memory-users.repository.js';
import { normalizeEmail, UsersRepository } from './users.repository.js';

const input = (email: string) => ({ email, passwordHash: 'hash-1' });

describe('normalizeEmail', () => {
  it('trims and lowercases', () => {
    expect(normalizeEmail('  A@X.Com ')).toBe('a@x.com');
  });
});

describe('MemoryUsersRepository', () => {
  it('creates a user with a random UUID, defaults and normalized email', async () => {
    const repo = new MemoryUsersRepository();
    const a = await repo.create(input(' A@X.com '));
    const b = await repo.create(input('b@x.com'));
    if (a === 'duplicate' || b === 'duplicate') throw new Error('unexpected duplicate');
    expect(a.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(a.id).not.toBe(b.id);
    expect(a).toMatchObject({ email: 'a@x.com', roles: [], scopes: [], banned: false });
  });

  it('returns duplicate after normalization', async () => {
    const repo = new MemoryUsersRepository();
    await repo.create(input('a@x.com'));
    expect(await repo.create(input('  A@X.COM '))).toBe('duplicate');
  });

  it('finds by normalized email and by id', async () => {
    const repo = new MemoryUsersRepository();
    const user = await repo.create({ ...input('a@x.com'), roles: ['admin'], scopes: ['read'] });
    if (user === 'duplicate') throw new Error('unexpected duplicate');
    expect((await repo.findByEmail(' A@X.com '))?.id).toBe(user.id);
    expect((await repo.findById(user.id))?.roles).toEqual(['admin']);
    expect(await repo.findByEmail('none@x.com')).toBeUndefined();
    expect(await repo.findById('nope')).toBeUndefined();
  });

  it('persists updatePasswordHash and setBanned', async () => {
    const repo = new MemoryUsersRepository();
    const user = await repo.create(input('a@x.com'));
    if (user === 'duplicate') throw new Error('unexpected duplicate');
    await repo.updatePasswordHash(user.id, 'hash-2');
    await repo.setBanned(user.id, true);
    expect(await repo.findById(user.id)).toMatchObject({ passwordHash: 'hash-2', banned: true });
  });

  it('ignores updates for an unknown id', async () => {
    const repo = new MemoryUsersRepository();
    await expect(repo.updatePasswordHash('nope', 'h')).resolves.toBeUndefined();
    await expect(repo.setBanned('nope', true)).resolves.toBeUndefined();
  });

  it('stores and returns copies', async () => {
    const repo = new MemoryUsersRepository();
    const roles = ['admin'];
    const created = await repo.create({ ...input('a@x.com'), roles });
    if (created === 'duplicate') throw new Error('unexpected duplicate');
    roles.push('root');
    created.roles.push('hacker');
    created.banned = true;
    const found = await repo.findById(created.id);
    if (!found) throw new Error('missing');
    expect(found.roles).toEqual(['admin']);
    expect(found.banned).toBe(false);
    found.scopes.push('x');
    found.passwordHash = 'tampered';
    expect(await repo.findById(created.id)).toMatchObject({ scopes: [], passwordHash: 'hash-1' });
  });
});

describe('StorageModule.forRoot', () => {
  it('provides the users repository and both token stores', async () => {
    const config = { loginLimit: { limit: 5, ttlMs: 60000 } } as AuthServerConfig;
    const moduleRef = await Test.createTestingModule({ imports: [StorageModule.forRoot(config)] }).compile();
    expect(moduleRef.get(UsersRepository)).toBeInstanceOf(MemoryUsersRepository);
    expect(moduleRef.get(REFRESH_TOKEN_STORE)).toBeInstanceOf(MemoryRefreshTokenStore);
    expect(moduleRef.get(REVOCATION_STORE)).toBeInstanceOf(MemoryTokenRevocationStore);
  });

  it('is global: a consumer module that does not import it can inject the providers', async () => {
    @Injectable()
    class Consumer {
      constructor(
        readonly users: UsersRepository,
        @Inject(REFRESH_TOKEN_STORE) readonly refresh: unknown,
      ) {}
    }
    @Module({ providers: [Consumer] })
    class FeatureModule {}

    const config = { loginLimit: { limit: 5, ttlMs: 60000 } } as AuthServerConfig;
    const moduleRef = await Test.createTestingModule({
      imports: [StorageModule.forRoot(config), FeatureModule],
    }).compile();
    const consumer = moduleRef.select(FeatureModule).get(Consumer);
    expect(consumer.users).toBeInstanceOf(MemoryUsersRepository);
    expect(consumer.refresh).toBeInstanceOf(MemoryRefreshTokenStore);
  });
});

describe.skipIf(!process.env.DATABASE_URL)('StorageModule.forRoot with databaseUrl', () => {
  const { freshUrl } = usePgTestDb();
  it('provides the Postgres implementations and closes the pool on shutdown', async () => {
    const config = { databaseUrl: await freshUrl(), loginLimit: { limit: 5, ttlMs: 60000 } } as AuthServerConfig;
    const moduleRef = await Test.createTestingModule({ imports: [StorageModule.forRoot(config)] }).compile();
    await moduleRef.init();
    try {
      expect(moduleRef.get(UsersRepository)).toBeInstanceOf(PgUsersRepository);
      expect(moduleRef.get(REFRESH_TOKEN_STORE)).toBeInstanceOf(PgRefreshTokenStore);
      expect(moduleRef.get(REVOCATION_STORE)).toBeInstanceOf(PgTokenRevocationStore);
    } finally {
      await moduleRef.close();
    }
  });
});
