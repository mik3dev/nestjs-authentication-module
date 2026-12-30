import { createEnvelope, EnvelopeError, type Envelope } from '@mik3dev/auth-envelope';
import { describe, expect, it, vi } from 'vitest';

const failNextGenerate = vi.hoisted(() => ({ on: false }));
vi.mock('node:crypto', async importOriginal => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  return {
    ...actual,
    generateKeyPairSync: ((...args: Parameters<typeof actual.generateKeyPairSync>) => {
      if (failNextGenerate.on) {
        failNextGenerate.on = false;
        throw new Error('boom');
      }
      return (actual.generateKeyPairSync as (...a: unknown[]) => unknown)(...args);
    }) as typeof actual.generateKeyPairSync,
  };
});
import { loadAuthServerConfig } from '../config.js';
import { generateDevSecrets } from '../dev-secrets.js';
import { RotationTooSoonError, SealedKeyStore } from './sealed-key-store.js';

const RETIRE_MS = 600_000;

async function setup() {
  const config = loadAuthServerConfig(await generateDevSecrets());
  const real = createEnvelope({
    keks: [{ id: config.kekId, mode: 'aes-kw', key: config.kek, current: true }],
  });
  const calls: string[] = [];
  const opened: Buffer[] = [];
  const envelope: Envelope = {
    ...real,
    open: async (sealed, context) => {
      calls.push(context);
      const buffer = await real.open(sealed, context);
      opened.push(buffer);
      return buffer;
    },
  };
  let clock = 1_000_000;
  const now = () => clock;
  const advance = (ms: number) => {
    clock += ms;
  };
  const open = (sealed = config.sealedSigningKeys) =>
    SealedKeyStore.open(envelope, sealed, { retireAfterMs: RETIRE_MS, now });
  return { config, envelope, calls, opened, open, advance };
}

describe('SealedKeyStore', () => {
  it('opens both sealed keys with their boot contexts and keeps the configured kids', async () => {
    const { config, calls, open } = await setup();
    const store = await open();
    const { active, next } = config.sealedSigningKeys;
    expect(calls.toSorted()).toEqual(
      [`boot:signing-key:${active.kid}`, `boot:signing-key:${next.kid}`].toSorted(),
    );
    const signing = await store.getActiveSigningKey();
    expect(signing.kid).toBe(active.kid);
    expect(signing.status).toBe('active');
    expect(signing.privateKey).toBeDefined();
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => [k.kid, k.status])).toEqual([
      [active.kid, 'active'],
      [next.kid, 'next'],
    ]);
  });

  it('answers for its own algorithm only', async () => {
    const { open } = await setup();
    const store = await open();
    expect((await store.getActiveSigningKey('Ed25519')).alg).toBe('Ed25519');
    await expect(store.getActiveSigningKey('RS256')).rejects.toThrow('no active signing key');
  });

  it('zeroes every opened buffer', async () => {
    const { opened, open } = await setup();
    await open();
    expect(opened).toHaveLength(2);
    for (const buffer of opened) expect(buffer.every(byte => byte === 0)).toBe(true);
  });

  it('rotate promotes next, retires active without its private key, and publishes a new next', async () => {
    const { config, open } = await setup();
    const store = await open();
    const { active, next } = config.sealedSigningKeys;
    const promoted = await store.rotate();
    expect(promoted.kid).toBe(next.kid);
    expect(promoted.status).toBe('active');
    expect((await store.getActiveSigningKey()).kid).toBe(next.kid);
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next', 'retiring']);
    expect(keys[2].kid).toBe(active.kid);
    expect(keys[2].privateKey).toBeUndefined();
    expect([active.kid, next.kid]).not.toContain(keys[1].kid);
    expect(keys[1].privateKey).toBeDefined();
  });

  it('drops a retiring key once retireAfterMs has passed, not before', async () => {
    const { open, advance } = await setup();
    const store = await open();
    await store.rotate();
    advance(RETIRE_MS - 1);
    expect(await store.getVerificationKeys()).toHaveLength(3);
    advance(1);
    expect(await store.getVerificationKeys()).toHaveLength(2);
  });

  it('orders retiring keys newest first across rotations', async () => {
    const { config, open, advance } = await setup();
    const store = await open();
    await store.rotate();
    advance(10);
    await store.rotate();
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next', 'retiring', 'retiring']);
    expect(keys[2].kid).toBe(config.sealedSigningKeys.next.kid);
    expect(keys[3].kid).toBe(config.sealedSigningKeys.active.kid);
  });

  it('serializes concurrent rotations into two successive ones', async () => {
    const { open } = await setup();
    const store = await open();
    const before = await store.getVerificationKeys();
    const [first, second] = await Promise.all([store.rotate(), store.rotate()]);
    expect(first.kid).toBe(before[1].kid);
    expect(second.kid).not.toBe(first.kid);
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next', 'retiring', 'retiring']);
    expect(keys[0].kid).toBe(second.kid);
    expect(keys[2].kid).toBe(first.kid);
  });

  it('fails closed with an EnvelopeError when the sealed value is bound to another kid', async () => {
    const { config, open } = await setup();
    const { active, next } = config.sealedSigningKeys;
    const swapped = {
      active: { kid: active.kid, sealed: next.sealed },
      next,
    };
    await expect(open(swapped)).rejects.toBeInstanceOf(EnvelopeError);
  });

  it('fails closed on a tampered sealed value without leaking material', async () => {
    const { config, open } = await setup();
    const { active, next } = config.sealedSigningKeys;
    const tampered = `${active.sealed.slice(0, -2)}${active.sealed.endsWith('AA') ? 'BB' : 'AA'}`;
    let message = '';
    try {
      await open({ active: { kid: active.kid, sealed: tampered }, next });
    } catch (error) {
      expect(error).toBeInstanceOf(EnvelopeError);
      message = (error as Error).message;
    }
    expect(message).not.toBe('');
    expect(message).not.toContain('PRIVATE KEY');
    expect(message).not.toContain(tampered);
  });

  it('rejects an invalid retireAfterMs', async () => {
    const { config, envelope } = await setup();
    for (const retireAfterMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(
        SealedKeyStore.open(envelope, config.sealedSigningKeys, { retireAfterMs }),
      ).rejects.toThrow('invalid retireAfterMs');
    }
  });

  it('rejects a sealed non-PEM payload with a constant error and zeroes the buffer', async () => {
    const { config, envelope, opened, open } = await setup();
    const { active, next } = config.sealedSigningKeys;
    const junk = await envelope.seal('not a pem', `boot:signing-key:${active.kid}`);
    await expect(open({ active: { kid: active.kid, sealed: junk }, next })).rejects.toThrow(
      'invalid sealed signing key',
    );
    expect(opened.at(-1)?.every(byte => byte === 0)).toBe(true);
  });

  it('rejects active and next with the same kid or the same key', async () => {
    const { config, envelope, open } = await setup();
    const { active } = config.sealedSigningKeys;
    await expect(open({ active, next: active })).rejects.toThrow('invalid sealed signing key');
    const pem = await envelope.open(active.sealed, `boot:signing-key:${active.kid}`);
    const other = { kid: 'other-kid', sealed: await envelope.seal(pem, 'boot:signing-key:other-kid') };
    await expect(open({ active, next: other })).rejects.toThrow('invalid sealed signing key');
  });

  it('leaves state untouched when a rotation fails, and the next rotate works', async () => {
    const { config, open } = await setup();
    const store = await open();
    const before = (await store.getVerificationKeys()).map(k => k.kid);
    failNextGenerate.on = true;
    await expect(store.rotate()).rejects.toThrow('boom');
    expect((await store.getVerificationKeys()).map(k => k.kid)).toEqual(before);
    const promoted = await store.rotate();
    expect(promoted.kid).toBe(config.sealedSigningKeys.next.kid);
  });

  it('prunes expired retiring keys during rotate', async () => {
    const { open, advance } = await setup();
    const store = await open();
    await store.rotate();
    advance(RETIRE_MS);
    await store.rotate();
    expect((await store.getVerificationKeys()).map(k => k.status)).toEqual([
      'active',
      'next',
      'retiring',
    ]);
  });
});

describe('SealedKeyStore minimum rotation interval', () => {
  const MIN_MS = 900_000;
  const openMin = async () => {
    const { config, envelope, advance } = await setup();
    let clock = 5_000_000;
    const store = await SealedKeyStore.open(envelope, config.sealedSigningKeys, {
      retireAfterMs: RETIRE_MS,
      minRotateIntervalMs: MIN_MS,
      now: () => clock,
    });
    return { store, advance: (ms: number) => (clock += ms), unused: advance };
  };

  it('allows the first rotation, refuses another before the interval, allows it at the interval', async () => {
    const { store, advance } = await openMin();
    await store.rotate();
    advance(MIN_MS - 1);
    const before = (await store.getVerificationKeys()).map(k => k.kid);
    await expect(store.rotate()).rejects.toBeInstanceOf(RotationTooSoonError);
    await expect(store.rotateAndDescribe()).rejects.toBeInstanceOf(RotationTooSoonError);
    expect((await store.getVerificationKeys()).map(k => k.kid)).toEqual(before);
    advance(1);
    await expect(store.rotate()).resolves.toBeDefined();
  });

  it('a failed rotation does not start the interval', async () => {
    const { store } = await openMin();
    failNextGenerate.on = true;
    await expect(store.rotate()).rejects.toThrow('boom');
    await expect(store.rotate()).resolves.toBeDefined();
  });

  it('serialized concurrent rotations: the second is refused', async () => {
    const { store } = await openMin();
    const results = await Promise.allSettled([store.rotate(), store.rotate()]);
    expect(results.map(r => r.status)).toEqual(['fulfilled', 'rejected']);
  });
});
