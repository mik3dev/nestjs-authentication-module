import { afterEach, describe, it, expect, vi } from 'vitest';
import {
  InternalServerErrorException,
  Logger,
  RequestTimeoutException,
  VersioningType,
  type INestApplication,
  type NestInterceptor,
  type VersioningOptions,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { throwError, timeout } from 'rxjs';
import { KeyError, MemoryKeyStore, type KeyStore, type ManagedKey } from '@mik3dev/auth-crypto';
import { JwksController } from './jwks.controller';
import { AUTH_KEY_STORE } from './tokens';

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

  it('answers 500 with no-store, and logs, when the store returns no keys', async () => {
    const store: KeyStore = {
      getActiveSigningKey: async () => Promise.reject(new KeyError('no active key')),
      getVerificationKeys: async () => [],
    };
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    const header = vi.fn();
    try {
      await expect(new JwksController(store).getJwks({ header })).rejects.toBeInstanceOf(
        InternalServerErrorException,
      );
      expect(header.mock.calls).toEqual([['Cache-Control', 'no-store']]);
      expect(error).toHaveBeenCalledWith(
        'Error generating JWKS: KeyError: keyStore returned no verification keys',
      );
    } finally {
      error.mockRestore();
    }
  });

  // Express's response and Fastify's reply both have header().
  it('is cacheable by clients, once the keys are known', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
    const header = vi.fn();
    await new JwksController(store).getJwks({ header });
    expect(header.mock.calls).toEqual([['Cache-Control', 'public, max-age=300']]);
  });
});

describe('JwksController over HTTP', () => {
  const PATH = '/.well-known/jwks.json';
  const PUBLIC = 'public, max-age=300';
  let app: INestApplication | undefined;

  afterEach(async () => {
    await app?.close();
    app = undefined;
    vi.restoreAllMocks();
  });

  async function start(
    store: KeyStore,
    setup: (app: INestApplication) => void = () => undefined,
  ): Promise<INestApplication> {
    const module = await Test.createTestingModule({
      controllers: [JwksController],
      providers: [{ provide: AUTH_KEY_STORE, useValue: store }],
    }).compile();
    app = module.createNestApplication({ logger: false });
    setup(app);
    await app.init();
    return app;
  }

  const generate = () => MemoryKeyStore.generate({ gracePeriodMs: 60_000 });

  it('sends the public Cache-Control on success', async () => {
    const res = await request((await start(await generate())).getHttpServer())
      .get(PATH)
      .expect(200);
    expect(res.headers['cache-control']).toBe(PUBLIC);
  });

  it('sends no public Cache-Control when a global interceptor fails the request', async () => {
    const failing: NestInterceptor = {
      intercept: () => throwError(() => new RequestTimeoutException()),
    };
    const server = await start(await generate(), a => a.useGlobalInterceptors(failing));
    const res = await request(server.getHttpServer()).get(PATH).expect(408);
    expect(res.headers['cache-control']).toBeUndefined();
  });

  it('sends no public Cache-Control when a global interceptor times out', async () => {
    const mem = await generate();
    let done!: () => void;
    const late = new Promise<void>(resolve => (done = resolve));
    const slow: KeyStore = {
      getActiveSigningKey: () => mem.getActiveSigningKey(),
      getVerificationKeys: async () => {
        await new Promise(resolve => setTimeout(resolve, 100));
        setImmediate(done);
        return mem.getVerificationKeys();
      },
    };
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    const impatient: NestInterceptor = { intercept: (_, next) => next.handle().pipe(timeout(10)) };
    const server = await start(slow, a => a.useGlobalInterceptors(impatient));
    const res = await request(server.getHttpServer()).get(PATH).expect(500);
    expect(res.headers['cache-control']).toBeUndefined();
    // The handler finishes after the answer was sent: that is not a JWKS failure.
    error.mockClear();
    await late;
    await new Promise(resolve => setImmediate(resolve));
    expect(error).not.toHaveBeenCalled();
  });

  const VERSIONING: Array<[string, VersioningOptions | undefined]> = [
    ['no', undefined],
    ['URI', { type: VersioningType.URI, defaultVersion: '1' }],
    ['header', { type: VersioningType.HEADER, header: 'v', defaultVersion: '1' }],
    ['media type', { type: VersioningType.MEDIA_TYPE, key: 'v=', defaultVersion: '1' }],
  ];

  it.each(VERSIONING)('keeps its path with %s versioning', async (_, versioning) => {
    const server = await start(await generate(), a => {
      if (versioning !== undefined) a.enableVersioning(versioning);
    });
    await request(server.getHttpServer()).get(PATH).expect(200);
  });
});
