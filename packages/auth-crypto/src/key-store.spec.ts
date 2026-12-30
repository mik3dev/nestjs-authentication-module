import { describe, expect, it } from 'vitest';
import { KeyError } from './errors';
import { MemoryKeyStore, StaticKeyStore } from './key-store';
import { ecPem, ed25519Pem } from './__fixtures__/keys';
import { mlDsaSupported } from './ml-dsa';

describe('StaticKeyStore', () => {
  it('StaticKeyStore: single key defaults to active and signs', async () => {
    const store = await StaticKeyStore.create([{ privateKey: ed25519Pem().privateKey }]);
    const key = await store.getActiveSigningKey();
    expect(key.status).toBe('active');
    expect(key.privateKey).toBeDefined();
    expect(await store.getVerificationKeys()).toHaveLength(1);
  });

  it('StaticKeyStore: rejects zero keys', async () => {
    await expect(StaticKeyStore.create([])).rejects.toBeInstanceOf(KeyError);
  });

  it('StaticKeyStore: rejects zero active keys, or several for one algorithm', async () => {
    const a = ed25519Pem();
    const b = ed25519Pem();
    await expect(
      StaticKeyStore.create([{ privateKey: a.privateKey }, { privateKey: b.privateKey }]),
    ).rejects.toThrow(new KeyError('only one active key per algorithm is allowed (Ed25519)'));
    await expect(
      StaticKeyStore.create([{ privateKey: a.privateKey, status: 'next' }]),
    ).rejects.toThrow(new KeyError('at least one active key is required'));
  });

  it('StaticKeyStore: one active key per algorithm, the first one listed is the default', async () => {
    const [ed, ec, edNext] = [ed25519Pem(), ecPem('P-256'), ed25519Pem()];
    const store = await StaticKeyStore.create([
      { privateKey: edNext.privateKey, status: 'next' },
      { privateKey: ec.privateKey },
      { privateKey: ed.privateKey },
    ]);
    expect((await store.getActiveSigningKey()).alg).toBe('ES256');
    expect((await store.getActiveSigningKey('ES256')).alg).toBe('ES256');
    const edKey = await store.getActiveSigningKey('Ed25519');
    expect([edKey.alg, edKey.status]).toEqual(['Ed25519', 'active']);
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => `${k.status} ${k.alg}`)).toEqual([
      'active ES256',
      'active Ed25519',
      'next Ed25519',
    ]);
  });

  it('StaticKeyStore: never answers with a key of another algorithm', async () => {
    const [ed, ec] = [ed25519Pem(), ecPem('P-256')];
    const store = await StaticKeyStore.create([
      { privateKey: ed.privateKey },
      { privateKey: ec.privateKey, status: 'next' },
    ]);
    // A `next` key is not a signing key yet.
    await expect(store.getActiveSigningKey('ES256')).rejects.toThrow(
      new KeyError('no active signing key for the requested algorithm'),
    );
    await expect(store.getActiveSigningKey('none' as never)).rejects.toBeInstanceOf(KeyError);
  });

  it('StaticKeyStore: every active key needs a privateKey', async () => {
    await expect(
      StaticKeyStore.create([
        { privateKey: ed25519Pem().privateKey },
        { publicKey: ecPem('P-256').publicKey },
      ]),
    ).rejects.toThrow(/requires a privateKey/);
  });

  it('StaticKeyStore: active key without privateKey is rejected', async () => {
    await expect(
      StaticKeyStore.create([{ publicKey: ed25519Pem().publicKey, status: 'active' }]),
    ).rejects.toThrow(/privateKey/);
  });

  it('StaticKeyStore: rejects duplicate kids', async () => {
    const pair = ed25519Pem();
    await expect(
      StaticKeyStore.create([
        { privateKey: pair.privateKey, status: 'active' },
        { privateKey: pair.privateKey, status: 'retiring' },
      ]),
    ).rejects.toThrow(/duplicate kid/);
  });

  it('StaticKeyStore: privateKey of a retiring input is dropped', async () => {
    const [a, r, n] = [ed25519Pem(), ed25519Pem(), ed25519Pem()];
    const store = await StaticKeyStore.create([
      { privateKey: a.privateKey, status: 'active' },
      { privateKey: r.privateKey, status: 'retiring' },
      { privateKey: n.privateKey, status: 'next' },
    ]);
    const keys = await store.getVerificationKeys();
    expect(keys.find(k => k.status === 'retiring')?.privateKey).toBeUndefined();
    expect(keys.find(k => k.status === 'retiring')?.publicKey).toBeDefined();
    // next keeps its privateKey: it must be able to sign once promoted
    expect(keys.find(k => k.status === 'next')?.privateKey).toBeDefined();
  });

  it('StaticKeyStore: honours custom kids and still rejects duplicates', async () => {
    const [a, b] = [ed25519Pem(), ed25519Pem()];
    const store = await StaticKeyStore.create([
      { privateKey: a.privateKey, kid: 'ours' },
      { publicKey: b.publicKey, status: 'retiring', kid: 'theirs' },
    ]);
    expect((await store.getVerificationKeys()).map(k => k.kid)).toEqual(['ours', 'theirs']);
    await expect(
      StaticKeyStore.create([
        { privateKey: a.privateKey, kid: 'same' },
        { publicKey: b.publicKey, status: 'retiring', kid: 'same' },
      ]),
    ).rejects.toThrow(/duplicate kid/);
  });

  it('StaticKeyStore: rejects the same key under two custom kids (duplicate key)', async () => {
    const pair = ed25519Pem();
    await expect(
      StaticKeyStore.create([
        { privateKey: pair.privateKey, kid: 'one' },
        { publicKey: pair.publicKey, status: 'retiring', kid: 'two' },
      ]),
    ).rejects.toThrow(/duplicate key/);
  });

  it('StaticKeyStore: verification keys include next, active and retiring', async () => {
    const [a, n, r] = [ed25519Pem(), ed25519Pem(), ed25519Pem()];
    const store = await StaticKeyStore.create([
      { privateKey: r.privateKey, status: 'retiring' },
      { publicKey: n.publicKey, status: 'next' },
      { privateKey: a.privateKey, status: 'active' },
    ]);
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next', 'retiring']);
    expect((await store.getActiveSigningKey()).status).toBe('active');
  });
});

describe('MemoryKeyStore', () => {
  const GRACE = 1000;

  it('MemoryKeyStore.generate: rejects an unknown option instead of ignoring it', async () => {
    const typo = { gracePeriodMs: GRACE, algo: 'ES256' };
    await expect(MemoryKeyStore.generate(typo)).rejects.toThrow(
      new KeyError('unknown option "algo"'),
    );
  });

  it('MemoryKeyStore.generate: Ed25519 by default, one active and one next key', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE });
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next']);
    expect(keys.every(k => k.alg === 'Ed25519')).toBe(true);
    expect((await store.getActiveSigningKey()).privateKey).toBeDefined();
  });

  it('MemoryKeyStore.rotate: next becomes active, old active becomes retiring, a new next is generated', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE });
    const [oldActive, oldNext] = await store.getVerificationKeys();
    const rotated = await store.rotate();
    expect(rotated.kid).toBe(oldNext.kid);
    expect(rotated.status).toBe('active');
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next', 'retiring']);
    expect(keys[0].kid).toBe(oldNext.kid);
    expect(keys[2].kid).toBe(oldActive.kid);
    expect(keys[1].kid).not.toBe(oldNext.kid);
    expect(keys[1].kid).not.toBe(oldActive.kid);
    // earlier objects are untouched (immutable)
    expect(oldActive.status).toBe('active');
    expect(oldNext.status).toBe('next');
  });

  it('MemoryKeyStore.rotate: the retiring key has no privateKey', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE });
    const [oldActive] = await store.getVerificationKeys();
    expect(oldActive.privateKey).toBeDefined();
    await store.rotate();
    const retiring = (await store.getVerificationKeys()).find(k => k.status === 'retiring');
    expect(retiring?.kid).toBe(oldActive.kid);
    expect(retiring?.privateKey).toBeUndefined();
    expect(retiring?.publicKey).toBeDefined();
  });

  it('MemoryKeyStore.rotate: the new active kid was already in getVerificationKeys() before rotate', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE });
    const before = (await store.getVerificationKeys()).map(k => k.kid);
    const rotated = await store.rotate();
    expect(before).toContain(rotated.kid);
  });

  it('MemoryKeyStore.rotate: overlapping rotations are serialized and keep the zero-downtime invariant', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE });
    const [oldActive, oldNext] = await store.getVerificationKeys();
    const [r1, r2] = await Promise.all([store.rotate(), store.rotate()]);
    // first promotes the published next; second promotes the next the first one published
    expect(r1.kid).toBe(oldNext.kid);
    expect(r2.kid).not.toBe(r1.kid);
    expect(r2.kid).not.toBe(oldActive.kid);
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual(['active', 'next', 'retiring', 'retiring']);
    expect(keys[0].kid).toBe(r2.kid);
    expect(keys.slice(2).map(k => k.kid)).toEqual([r1.kid, oldActive.kid]);
    expect(new Set(keys.map(k => k.kid)).size).toBe(4);
  });

  it('MemoryKeyStore: retiring key leaves getVerificationKeys() once now >= retiredAt + gracePeriodMs', async () => {
    let now = 10_000;
    const store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE, now: () => now });
    const [oldActive] = await store.getVerificationKeys();
    await store.rotate();
    now += GRACE - 1;
    expect((await store.getVerificationKeys()).map(k => k.kid)).toContain(oldActive.kid);
    now += 1;
    const after = await store.getVerificationKeys();
    expect(after.map(k => k.kid)).not.toContain(oldActive.kid);
    expect(after.map(k => k.status)).toEqual(['active', 'next']);
  });

  it('MemoryKeyStore.generate: rejects gracePeriodMs <= 0 or non-finite', async () => {
    for (const gracePeriodMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(MemoryKeyStore.generate({ gracePeriodMs })).rejects.toThrow(/gracePeriodMs/);
    }
  });

  it('MemoryKeyStore.generate: honours alg ES256', async () => {
    const store = await MemoryKeyStore.generate({ alg: 'ES256', gracePeriodMs: GRACE });
    const keys = await store.getVerificationKeys();
    expect(keys.every(k => k.alg === 'ES256' && k.publicJwk.crv === 'P-256')).toBe(true);
  });

  it('MemoryKeyStore.generate: rejects an unknown alg', async () => {
    await expect(
      MemoryKeyStore.generate({ alg: 'HS256' as never, gracePeriodMs: GRACE }),
    ).rejects.toBeInstanceOf(KeyError);
  });

  it('MemoryKeyStore: a list of algorithms gives one active and one next key for each', async () => {
    const store = await MemoryKeyStore.generate({ alg: ['Ed25519', 'ES256'], gracePeriodMs: GRACE });
    expect((await store.getVerificationKeys()).map(k => `${k.status} ${k.alg}`)).toEqual([
      'active Ed25519',
      'active ES256',
      'next Ed25519',
      'next ES256',
    ]);
    expect((await store.getActiveSigningKey()).alg).toBe('Ed25519');
    expect((await store.getActiveSigningKey('ES256')).alg).toBe('ES256');
    await expect(store.getActiveSigningKey('RS256')).rejects.toThrow(
      new KeyError('no active signing key for the requested algorithm'),
    );
  });

  it('MemoryKeyStore.rotate: every algorithm rotates together, to keys published before', async () => {
    let now = 10_000;
    const store = await MemoryKeyStore.generate({
      alg: ['Ed25519', 'ES256'],
      gracePeriodMs: GRACE,
      now: () => now,
    });
    const [edOld, ecOld, edNext, ecNext] = await store.getVerificationKeys();
    expect((await store.rotate()).kid).toBe(edNext.kid);
    expect((await store.getActiveSigningKey('ES256')).kid).toBe(ecNext.kid);
    const keys = await store.getVerificationKeys();
    expect(keys.map(k => k.status)).toEqual([
      'active',
      'active',
      'next',
      'next',
      'retiring',
      'retiring',
    ]);
    expect(keys.slice(4).map(k => k.kid)).toEqual([edOld.kid, ecOld.kid]);
    expect(keys.slice(4).every(k => k.privateKey === undefined)).toBe(true);
    now += GRACE;
    expect(await store.getVerificationKeys()).toHaveLength(4);
  });

  it.each([[[]], [['Ed25519', 'Ed25519']], [['Ed25519', 'HS256']], [5], [{}]])(
    'MemoryKeyStore.generate: rejects alg %j',
    async alg => {
      await expect(
        MemoryKeyStore.generate({ alg: alg as never, gracePeriodMs: GRACE }),
      ).rejects.toBeInstanceOf(KeyError);
    },
  );

  it.each(['ES384', 'RS256'] as const)('MemoryKeyStore.generate: honours alg %s', async alg => {
    const store = await MemoryKeyStore.generate({ alg, gracePeriodMs: GRACE });
    expect((await store.getActiveSigningKey()).alg).toBe(alg);
  });
});

describe('MemoryKeyStore ML-DSA-65', () => {
  it.runIf(mlDsaSupported())('MemoryKeyStore with alg ML-DSA-65 rotates and signs', async () => {
    const store = await MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs: 60_000 });
    const first = await store.getActiveSigningKey();
    expect(first.alg).toBe('ML-DSA-65');
    const rotated = await store.rotate();
    expect(rotated.alg).toBe('ML-DSA-65');
    expect(rotated.kid).not.toBe(first.kid);
    expect(rotated.privateKey).toBeDefined();
  });

  it.runIf(!mlDsaSupported())('MemoryKeyStore ML-DSA-65 throws the gate message', async () => {
    await expect(
      MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs: 1000 }),
    ).rejects.toThrow(/ML-DSA-65 requires Node >= 24\.7\.0/);
  });
});
