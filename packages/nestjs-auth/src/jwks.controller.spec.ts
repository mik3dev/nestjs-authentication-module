import { describe, it, expect, vi } from 'vitest';
import { InternalServerErrorException, Logger } from '@nestjs/common';
import { KeyError, MemoryKeyStore, type KeyStore, type ManagedKey } from '@mik3dev/auth-crypto';
import { JwksController } from './jwks.controller';

const PUBLIC_MEMBERS = new Set(['kty', 'crv', 'x', 'y', 'n', 'e', 'kid', 'alg', 'use']);

describe('JwksController', () => {
  it('jwks lists next + active + retiring kids, public members only', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
    await store.rotate(); // first active becomes retiring
    const expected = (await store.getVerificationKeys()).map(k => k.kid);
    expect(expected).toHaveLength(3);

    const { keys } = await new JwksController(store).getJwks();

    expect(keys.map(k => k.kid)).toEqual(expected);
    for (const jwk of keys) {
      expect(Object.keys(jwk).every(m => PUBLIC_MEMBERS.has(m))).toBe(true);
      expect(jwk).not.toHaveProperty('d');
      expect(jwk).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519', use: 'sig' });
    }
  });

  it('jwks never publishes private or extra members from a custom store', async () => {
    const mem = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
    const real = await mem.getActiveSigningKey();
    const hostile = {
      ...real,
      publicJwk: { ...real.publicJwk, kid: 'spoofed', d: 'D', p: 'P', k: 'K', extra: 'X' },
    } as unknown as ManagedKey;
    const store: KeyStore = {
      getActiveSigningKey: async () => hostile,
      getVerificationKeys: async () => [hostile],
    };
    const { keys } = await new JwksController(store).getJwks();
    expect(keys).toHaveLength(1);
    expect(Object.keys(keys[0]).every(m => PUBLIC_MEMBERS.has(m))).toBe(true);
    expect(keys[0].kid).toBe(real.kid);
  });

  it('jwks reflects rotate() without restart', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
    const controller = new JwksController(store);
    const before = (await controller.getJwks()).keys.map(k => k.kid);

    await store.rotate();
    const after = (await controller.getJwks()).keys.map(k => k.kid);

    expect(after).not.toEqual(before);
    expect(after).toHaveLength(3);
    expect(after).toEqual(expect.arrayContaining(before));
  });

  it('jwks errors are logged without key material and return 500', async () => {
    const secret = '-----BEGIN PRIVATE KEY----- leaked';
    const store: KeyStore = {
      getActiveSigningKey: () => Promise.reject(new Error(secret)),
      getVerificationKeys: () => Promise.reject(new Error(secret)),
    };
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    try {
      const failure: unknown = await new JwksController(store).getJwks().catch((e: unknown) => e);
      expect(failure).toBeInstanceOf(InternalServerErrorException);
      expect((failure as InternalServerErrorException).getStatus()).toBe(500);
      expect((failure as Error).cause).toBeUndefined();
      expect(error).toHaveBeenCalledTimes(1);
      expect(JSON.stringify(error.mock.calls)).not.toContain('PRIVATE KEY');
    } finally {
      error.mockRestore();
    }
  });

  it('logs the message of a KeyError (never key material by construction)', async () => {
    const store: KeyStore = {
      getActiveSigningKey: () => Promise.reject(new KeyError('no active key')),
      getVerificationKeys: () => Promise.reject(new KeyError('no active key')),
    };
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    try {
      await expect(new JwksController(store).getJwks()).rejects.toBeInstanceOf(
        InternalServerErrorException,
      );
      expect(error).toHaveBeenCalledWith('Error generating JWKS: KeyError: no active key');
    } finally {
      error.mockRestore();
    }
  });

  it('is cacheable by clients', () => {
    const headers = Reflect.getMetadata('__headers__', JwksController.prototype.getJwks) as Array<{
      name: string;
      value: string;
    }>;
    expect(headers).toContainEqual({ name: 'Cache-Control', value: 'public, max-age=300' });
  });
});
