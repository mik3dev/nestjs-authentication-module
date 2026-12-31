import crypto from 'node:crypto';
import os from 'node:os';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Argon2Params } from './argon2';
import { createPasswordHasher, defaultConcurrency, type PasswordHasherOptions } from './hasher';
import { PasswordQueueFullError } from './semaphore';

const state = vi.hoisted(() => ({
  calls: [] as { memory: number; passes: number; parallelism: number }[],
  inFlight: 0,
  maxInFlight: 0,
  failNext: undefined as Error | undefined,
  instant: false,
  nodeMissing: false,
}));

vi.mock('./argon2', async (importOriginal) => {
  const real = await importOriginal<typeof import('./argon2')>();
  return {
    ...real,
    assertArgon2Available: (): void => {
      if (state.nodeMissing) {
        throw new Error('@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)');
      }
      real.assertArgon2Available();
    },
    runArgon2: async (p: Argon2Params): Promise<Buffer> => {
      state.calls.push({ memory: p.memory, passes: p.passes, parallelism: p.parallelism });
      state.inFlight++;
      state.maxInFlight = Math.max(state.maxInFlight, state.inFlight);
      try {
        if (state.failNext) {
          const err = state.failNext;
          state.failNext = undefined;
          throw err;
        }
        if (state.instant) return Buffer.alloc(p.tagLength);
        return await real.runArgon2(p);
      } finally {
        state.inFlight--;
      }
    },
  };
});

const REF =
  '$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc';
const PW = 'correct horse battery staple';
const secret = (fill: number): Uint8Array => new Uint8Array(32).fill(fill);

/** A species result whose length is always 1: it would satisfy a `.length !== 1` check. */
class FakeSpecies {
  get length(): number {
    return 1;
  }
}

/**
 * Runs `fn` once with `Array.prototype.constructor` and once with `Array[Symbol.species]`
 * redirected to FakeSpecies, restoring both in `finally`. Returns each run's outcome so the
 * assertions run on clean intrinsics.
 */
function underSpeciesPollution<T>(fn: () => T): ({ value: T } | { error: unknown })[] {
  const ctor = Object.getOwnPropertyDescriptor(Array.prototype, 'constructor') as PropertyDescriptor;
  const species = Object.getOwnPropertyDescriptor(Array, Symbol.species) as PropertyDescriptor;
  const pollute = [
    (): void => {
      Object.defineProperty(Array.prototype, 'constructor', {
        value: { [Symbol.species]: FakeSpecies },
        configurable: true,
        writable: true,
      });
    },
    (): void => {
      Object.defineProperty(Array, Symbol.species, { get: () => FakeSpecies, configurable: true });
    },
  ];
  const out: ({ value: T } | { error: unknown })[] = [];
  for (const p of pollute) {
    let outcome: { value: T } | { error: unknown };
    try {
      p();
      outcome = { value: fn() };
    } catch (error) {
      outcome = { error };
    } finally {
      Object.defineProperty(Array.prototype, 'constructor', ctor);
      Object.defineProperty(Array, Symbol.species, species);
    }
    out.push(outcome);
  }
  return out;
}
const b64 = (n: number, fill = 7): string =>
  Buffer.alloc(n, fill).toString('base64').replace(/=+$/, '');
const stored = (params: string): string => `$argon2id$v=19$${params}$${b64(16)}$${b64(32)}`;

beforeEach(() => {
  state.calls = [];
  state.inFlight = 0;
  state.maxInFlight = 0;
  state.failNext = undefined;
  state.instant = false;
  state.nodeMissing = false;
});

afterEach(() => vi.restoreAllMocks());

describe('createPasswordHasher basics', () => {
  const hasher = createPasswordHasher();

  it('round trips and rejects a wrong password', async () => {
    const h = await hasher.hash(PW);
    expect(h).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    await expect(hasher.verify(h, PW)).resolves.toBe(true);
    await expect(hasher.verify(h, `${PW}!`)).resolves.toBe(false);
  });

  it('salts every hash', async () => {
    expect(await hasher.hash(PW)).not.toBe(await hasher.hash(PW));
  });

  it('verifies the argon2 reference PHC string without pepper', async () => {
    await expect(hasher.verify(REF, 'password')).resolves.toBe(true);
  });

  it('NFKC-normalizes before hashing', async () => {
    const h = await hasher.hash('é');
    await expect(hasher.verify(h, 'é')).resolves.toBe(true);
  });

  it.each<[string, unknown]>([
    ['empty', ''],
    ['1025 bytes', 'a'.repeat(1025)],
    ['number', 42],
    ['undefined', undefined],
  ])('hash rejects %s without running argon2', async (_name, input) => {
    await expect(hasher.hash(input as string)).rejects.toThrow(/^invalid password$/);
    expect(state.calls).toHaveLength(0);
  });

  it('verify returns false for wrong input types without throwing', async () => {
    const h = await hasher.hash(PW);
    await expect(hasher.verify(undefined as unknown as string, PW)).resolves.toBe(false);
    await expect(hasher.verify(h, 42 as unknown as string)).resolves.toBe(false);
  });
});

describe('options', () => {
  function manyPeppers(n: number): { id: string; secret: Uint8Array; current?: boolean }[] {
    return Array.from({ length: n }, (_, i) => ({ id: `p${i}`, secret: secret(i + 1), current: i === 0 }));
  }

  it('accepts up to 64 peppers', () => {
    expect(() => createPasswordHasher({ peppers: manyPeppers(64) })).not.toThrow();
  });

  it('rejects a peppers Proxy that reports a short length, then a long one', () => {
    let reads = 0;
    const peppers = new Proxy(manyPeppers(65), {
      get: (t, k, r) => (k === 'length' && reads++ === 0 ? 1 : Reflect.get(t, k, r)),
    });
    expect(() => createPasswordHasher({ peppers })).toThrow('invalid password hasher options');
    expect(reads).toBeGreaterThan(1);
  });

  const pepper = (id: string, fill = 1, current?: boolean): PasswordHasherOptions['peppers'] =>
    [current === undefined ? { id, secret: secret(fill) } : { id, secret: secret(fill), current }];

  it.each<[string, unknown]>([
    ['memoryKiB 19455', { memoryKiB: 19455 }],
    ['memoryKiB 1048577', { memoryKiB: 1048577 }],
    ['memoryKiB 19456.5', { memoryKiB: 19456.5 }],
    ['memoryKiB string', { memoryKiB: '19456' }],
    ['passes 1', { passes: 1 }],
    ['passes 65', { passes: 65 }],
    ['parallelism 0', { parallelism: 0 }],
    ['parallelism 17', { parallelism: 17 }],
    ['maxStoredMemoryKiB 19455', { maxStoredMemoryKiB: 19455 }],
    ['maxStoredMemoryKiB 1048577', { maxStoredMemoryKiB: 1048577 }],
    ['maxStoredMemoryKiB 1.5', { maxStoredMemoryKiB: 262144.5 }],
    ['maxStoredPasses 1', { maxStoredPasses: 1 }],
    ['maxStoredPasses 65', { maxStoredPasses: 65 }],
    ['maxStoredPasses string', { maxStoredPasses: '16' }],
    ['maxConcurrency 0', { maxConcurrency: 0 }],
    ['maxConcurrency 257', { maxConcurrency: 257 }],
    ['maxConcurrency 1.5', { maxConcurrency: 1.5 }],
    ['maxQueue -1', { maxQueue: -1 }],
    ['maxQueue 1.5', { maxQueue: 1.5 }],
    ['maxQueue Infinity', { maxQueue: Number.POSITIVE_INFINITY }],
    ['maxQueue string', { maxQueue: '10' }],
    ['pepper secret 31 bytes', { peppers: [{ id: 'p1', secret: new Uint8Array(31).fill(1) }] }],
    ['pepper secret string', { peppers: [{ id: 'p1', secret: 'x'.repeat(40) }] }],
    ['pepper secret all zeros', { peppers: [{ id: 'p1', secret: new Uint8Array(32) }] }],
    ['pepper secret all zeros (64 B Buffer)', { peppers: [{ id: 'p1', secret: Buffer.alloc(64) }] }],
    ['pepper not an object', { peppers: ['p1'] }],
    ['peppers not an array', { peppers: { id: 'p1', secret: secret(1) } }],
    [
      'duplicate ids',
      {
        peppers: [
          { id: 'p1', secret: secret(1), current: true },
          { id: 'p1', secret: secret(2) },
        ],
      },
    ],
    ['bad id', { peppers: pepper('a b') }],
    ['id too long', { peppers: pepper('a'.repeat(33)) }],
    ['id not a string', { peppers: [{ id: 1, secret: secret(1) }] }],
    ['current not boolean', { peppers: [{ id: 'p1', secret: secret(1), current: 'yes' }] }],
    ['sole pepper current false', { peppers: pepper('p1', 1, false) }],
    [
      'two current',
      {
        peppers: [
          { id: 'p1', secret: secret(1), current: true },
          { id: 'p2', secret: secret(2), current: true },
        ],
      },
    ],
    [
      'two peppers none current',
      {
        peppers: [
          { id: 'p1', secret: secret(1) },
          { id: 'p2', secret: secret(2) },
        ],
      },
    ],
    ['allowUnpepperedHashes non-boolean', { allowUnpepperedHashes: 'true' }],
    ['typo pepper', { pepper: [{ id: 'p1', secret: secret(1) }] }],
    ['unknown top-level key', { memory: 19456 }],
    ['symbol key', { [Symbol('x')]: 1 }],
    ['unknown pepper key', { peppers: [{ id: 'p1', secret: secret(1), extra: 1 }] }],
    // eslint-disable-next-line no-sparse-arrays
    ['sparse peppers', { peppers: [, { id: 'p1', secret: secret(1) }] }],
    ['65 peppers', { peppers: manyPeppers(65) }],
    ['huge peppers length', { peppers: new Array(2 ** 32 - 1) }],
    ['null options', null],
    ['string options', 'x'],
  ])('rejects %s without echoing values', (_name, options) => {
    let caught: unknown;
    try {
      createPasswordHasher(options as PasswordHasherOptions);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toBe('invalid password hasher options');
  });

  it('accepts boundary values and an empty pepper list', () => {
    expect(() =>
      createPasswordHasher({
        memoryKiB: 1048576,
        passes: 64,
        parallelism: 16,
        maxConcurrency: 256,
        peppers: [],
        allowUnpepperedHashes: false,
      }),
    ).not.toThrow();
    expect(() => createPasswordHasher({ maxConcurrency: 1, peppers: pepper('p1', 1, true) })).not.toThrow();
  });

  it('accepts known keys set to undefined', () => {
    expect(() =>
      createPasswordHasher({
        memoryKiB: undefined,
        passes: undefined,
        parallelism: undefined,
        peppers: [{ id: 'p1', secret: secret(1), current: undefined }],
        allowUnpepperedHashes: undefined,
        maxConcurrency: undefined,
        maxQueue: undefined,
      }),
    ).not.toThrow();
    expect(() => createPasswordHasher({ peppers: undefined })).not.toThrow();
  });

  it('reads options as own properties only (Object.prototype pollution is ignored)', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.peppers = [{ id: 'evil', secret: secret(3), current: true }];
    proto.memoryKiB = 1; // invalid if it were read
    proto.allowUnpepperedHashes = 'yes';
    try {
      const h = await createPasswordHasher({}).hash(PW);
      expect(h).not.toContain('pv=');
      expect(h).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    } finally {
      delete proto.peppers;
      delete proto.memoryKiB;
      delete proto.allowUnpepperedHashes;
    }
  });

  it('a polluted pv or current changes nothing in a hasher without peppers', async () => {
    const hasher = createPasswordHasher();
    const before = await hasher.hash(PW);
    const migrating = createPasswordHasher({
      peppers: [{ id: 'p1', secret: secret(1) }],
      allowUnpepperedHashes: true,
    });
    const proto = Object.prototype as Record<string, unknown>;
    proto.pv = 'p1';
    proto.current = { id: 'evil', secret: secret(3) };
    try {
      const h = await hasher.hash(PW);
      expect(h).not.toContain('pv=');
      expect(await hasher.verify(before, PW)).toBe(true);
      expect(hasher.needsRehash(before)).toBe(false);
      expect(await createPasswordHasher().hash(PW)).not.toContain('pv=');
      expect(await createPasswordHasher({ peppers: [] }).hash(PW)).not.toContain('pv=');
      expect(await migrating.verify(before, PW)).toBe(true);
      expect(migrating.needsRehash(before)).toBe(true);
    } finally {
      delete proto.pv;
      delete proto.current;
    }
  });

  it('a hole in peppers is refused even when Object.prototype has that index', () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto['0'] = { id: 'evil', secret: secret(3), current: true };
    let error: unknown;
    try {
      createPasswordHasher({ peppers: new Array(1) as never });
    } catch (e) {
      error = e;
    } finally {
      delete proto['0'];
    }
    expect((error as Error | undefined)?.message).toBe('invalid password hasher options');
  });

  it('reads pepper fields as own properties only', () => {
    const inherited = Object.assign(Object.create({ secret: secret(4) }), { id: 'p1' });
    expect(() => createPasswordHasher({ peppers: [inherited] })).toThrow(
      new Error('invalid password hasher options'),
    );
  });

  it('maps a throwing option getter to the constant message', () => {
    const options = {
      get passes(): number {
        throw new Error('getter detail');
      },
    };
    expect(() => createPasswordHasher(options)).toThrow(new Error('invalid password hasher options'));
    const pepperEntry = {
      id: 'p1',
      get secret(): Uint8Array {
        throw new Error('getter detail');
      },
    };
    expect(() => createPasswordHasher({ peppers: [pepperEntry] })).toThrow(
      new Error('invalid password hasher options'),
    );
  });

  it('keeps the caller own value when Object.prototype has an accessor for that key', async () => {
    Object.defineProperty(Object.prototype, 'memoryKiB', {
      get: () => 19456,
      set: () => {}, // would swallow an assignment
      configurable: true,
    });
    try {
      const h = await createPasswordHasher({ memoryKiB: 32768 }).hash(PW);
      expect(h).toMatch(/^\$argon2id\$v=19\$m=32768,t=2,p=1\$/);
    } finally {
      delete (Object.prototype as Record<string, unknown>).memoryKiB;
    }
  });

  it('works when Object.prototype has a non-writable property for an allowed key', async () => {
    Object.defineProperty(Object.prototype, 'passes', { value: 64, writable: false, configurable: true });
    Object.defineProperty(Object.prototype, 'secret', { value: 1, writable: false, configurable: true });
    try {
      const hasher = createPasswordHasher({ passes: 3, peppers: [{ id: 'p1', secret: secret(5) }] });
      expect(await hasher.hash(PW)).toMatch(/^\$argon2id\$v=19\$m=19456,t=3,p=1,pv=p1\$/);
      expect(() => createPasswordHasher({})).not.toThrow();
    } finally {
      delete (Object.prototype as Record<string, unknown>).passes;
      delete (Object.prototype as Record<string, unknown>).secret;
    }
  });

  it('a polluted Object.prototype.secret / associatedData does not reach crypto.argon2', async () => {
    const hasher = createPasswordHasher();
    const h = await hasher.hash(PW);
    const proto = Object.prototype as Record<string, unknown>;
    proto.secret = Buffer.alloc(32, 1);
    proto.associatedData = Buffer.alloc(8, 2);
    try {
      await expect(hasher.verify(h, PW)).resolves.toBe(true);
    } finally {
      delete proto.secret;
      delete proto.associatedData;
    }
  });

  it('maps a Proxy peppers array whose index getter throws to the constant message', () => {
    const peppers = new Proxy([{ id: 'p1', secret: secret(1) }], {
      get(target, key, receiver) {
        if (key === '0') throw new Error('index detail');
        return Reflect.get(target, key, receiver);
      },
    });
    expect(() => createPasswordHasher({ peppers })).toThrow(new Error('invalid password hasher options'));
  });

  it('takes the pepper length from the internal slot, not an overridable byteLength / length', () => {
    const short = Object.defineProperties(new Uint8Array(1).fill(1), {
      byteLength: { value: 64 },
      length: { value: 64 },
    });
    expect(() => createPasswordHasher({ peppers: [{ id: 'p1', secret: short }] })).toThrow(
      new Error('invalid password hasher options'),
    );
    // A real 32-byte secret with a lying (small) length still works: the slot is what counts.
    const lying = Object.defineProperties(secret(1), { byteLength: { value: 1 }, length: { value: 1 } });
    expect(() => createPasswordHasher({ peppers: [{ id: 'p1', secret: lying }] })).not.toThrow();
  });

  it('requires a real Uint8Array pepper (internal slot): spoofed array-likes and Proxies fail', () => {
    const spoof = (extra: PropertyDescriptorMap = {}): unknown =>
      Object.create(Uint8Array.prototype, {
        [Symbol.iterator]: { value: undefined },
        length: { value: 64 },
        0: { value: 1 },
        ...extra,
      });
    const tagged = spoof({ [Symbol.toStringTag]: { value: 'Uint8Array' } });
    expect(spoof() instanceof Uint8Array).toBe(true);
    expect(Object.prototype.toString.call(tagged)).toBe('[object Uint8Array]');
    const detached = new Uint8Array(32).fill(1);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    for (const s of [
      spoof(),
      tagged,
      new Proxy(secret(1), {}),
      new Uint8ClampedArray(32).fill(1),
      new DataView(secret(1).buffer),
      detached,
    ]) {
      expect(() => createPasswordHasher({ peppers: [{ id: 'p1', secret: s as never }] })).toThrow(
        new Error('invalid password hasher options'),
      );
    }
  });

  it('accepts a real Buffer, Uint8Array and a Uint8Array subarray view as pepper', async () => {
    const backing = Buffer.alloc(48, 3);
    for (const s of [Buffer.alloc(32, 1), new Uint8Array(32).fill(2), backing.subarray(8, 40)]) {
      const hasher = createPasswordHasher({ peppers: [{ id: 'p1', secret: s }] });
      expect(await hasher.verify(await hasher.hash('correct horse'), 'correct horse')).toBe(true);
    }
  });

  it('maps a revoked Proxy or a throwing getPrototypeOf trap to the constant message', () => {
    const revoked = (): object => {
      const { proxy, revoke } = Proxy.revocable({}, {});
      revoke();
      return proxy;
    };
    const protoTrap = new Proxy(secret(1), {
      getPrototypeOf() {
        throw new Error('trap detail');
      },
    });
    for (const options of [
      [],
      revoked(),
      { peppers: revoked() },
      { peppers: [revoked()] },
      { peppers: [{ id: 'p1', secret: revoked() }] },
      { peppers: [{ id: 'p1', secret: protoTrap }] },
    ]) {
      expect(() => createPasswordHasher(options as never)).toThrow(
        new Error('invalid password hasher options'),
      );
    }
  });

  it('maps a throwing ownKeys trap to the constant message', () => {
    const trap = new Proxy({}, { ownKeys: () => { throw new Error('trap detail'); } });
    expect(() => createPasswordHasher(trap)).toThrow(new Error('invalid password hasher options'));
    expect(() => createPasswordHasher({ peppers: [trap as never] })).toThrow(
      new Error('invalid password hasher options'),
    );
  });

  it('throws the Node error when crypto.argon2 is unavailable', () => {
    state.nodeMissing = true;
    expect(() => createPasswordHasher()).toThrow(
      '@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)',
    );
  });

  it('does not retain the caller pepper secret array', async () => {
    const s = secret(9);
    const hasher = createPasswordHasher({ peppers: [{ id: 'p1', secret: s }] });
    const h = await hasher.hash(PW);
    s.fill(0);
    await expect(hasher.verify(h, PW)).resolves.toBe(true);
  });
});

describe('peppers', () => {
  const p1 = { id: 'p1', secret: secret(1) };
  const p2 = { id: 'p2', secret: secret(2) };

  it('records the pepper id and rotates', async () => {
    const h1 = await createPasswordHasher({ peppers: [p1] }).hash(PW);
    expect(h1).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1,pv=p1\$/);

    const plain = createPasswordHasher();
    await expect(plain.verify(h1, PW)).resolves.toBe(false);
    expect(plain.needsRehash(h1)).toBe(true);

    const rotated = createPasswordHasher({ peppers: [p1, { ...p2, current: true }] });
    await expect(rotated.verify(h1, PW)).resolves.toBe(true);
    await expect(rotated.verify(h1, 'wrong')).resolves.toBe(false);
    expect(rotated.needsRehash(h1)).toBe(true);
    const h2 = await rotated.hash(PW);
    expect(h2).toContain(',pv=p2$');
    expect(rotated.needsRehash(h2)).toBe(false);

    const onlyP2 = createPasswordHasher({ peppers: [p2] });
    await expect(onlyP2.verify(h1, PW)).resolves.toBe(false);
    await expect(onlyP2.verify(h2, PW)).resolves.toBe(true);
  });

  it('a pepper changes the stored tag', async () => {
    const peppered = createPasswordHasher({ peppers: [p1] });
    const h = await peppered.hash(PW);
    const unpeppered = h.replace(',pv=p1', '');
    await expect(createPasswordHasher().verify(unpeppered, PW)).resolves.toBe(false);
  });

  it('rejects unpeppered hashes unless allowUnpepperedHashes', async () => {
    const h = await createPasswordHasher().hash(PW);
    const strict = createPasswordHasher({ peppers: [p1] });
    await expect(strict.verify(h, PW)).resolves.toBe(false);
    expect(strict.needsRehash(h)).toBe(true);

    const migrating = createPasswordHasher({ peppers: [p1], allowUnpepperedHashes: true });
    await expect(migrating.verify(h, PW)).resolves.toBe(true);
    expect(migrating.needsRehash(h)).toBe(true);
  });
});

describe('needsRehash', () => {
  const hasher = createPasswordHasher();

  it('is false for a fresh hash and true for malformed input', async () => {
    const h = await hasher.hash(PW);
    expect(hasher.needsRehash(h)).toBe(false);
    expect(hasher.needsRehash('nope')).toBe(true);
    expect(hasher.needsRehash(undefined as unknown as string)).toBe(true);
    expect(hasher.needsRehash(stored('m=19456,t=17,p=1'))).toBe(true);
  });

  it.each<[string, PasswordHasherOptions]>([
    ['memory', { memoryKiB: 19457 }],
    ['passes', { passes: 3 }],
    ['parallelism', { parallelism: 2 }],
  ])('is true when %s is raised', async (_name, raised) => {
    const h = await hasher.hash(PW);
    expect(createPasswordHasher(raised).needsRehash(h)).toBe(true);
  });

  it('is true for a salt under 16 bytes or a tag under 32 bytes', async () => {
    const h = createPasswordHasher({ memoryKiB: 65536 });
    await expect(h.verify(REF, 'password')).resolves.toBe(true);
    expect(h.needsRehash(REF)).toBe(true);
    expect(h.needsRehash(`$argon2id$v=19$m=19456,t=2,p=1$${b64(16)}$${b64(31)}`)).toBe(true);
    expect(h.needsRehash(`$argon2id$v=19$m=19456,t=2,p=1$${b64(15)}$${b64(32)}`)).toBe(true);
    expect(createPasswordHasher().needsRehash(stored('m=19456,t=2,p=1'))).toBe(false);
  });

  it('is false when params are lowered', async () => {
    const strong = createPasswordHasher({ memoryKiB: 20000, passes: 3, parallelism: 2 });
    const h = await strong.hash(PW);
    expect(hasher.needsRehash(h)).toBe(false);
  });

  it('verifies with the params stored in the hash', async () => {
    const h = await createPasswordHasher({ passes: 3 }).hash(PW);
    await expect(hasher.verify(h, PW)).resolves.toBe(true);
    expect(state.calls.at(-1)).toMatchObject({ passes: 3 });
  });
});

describe('stored-hash bounds', () => {
  it('rejects m above the ceiling without running argon2 at that cost', async () => {
    const hasher = createPasswordHasher();
    await expect(hasher.verify(stored('m=262145,t=2,p=1'), PW)).resolves.toBe(false);
    expect(state.calls).toEqual([{ memory: 19456, passes: 2, parallelism: 1 }]);
  });

  it('raises the memory ceiling to the configured memoryKiB', () => {
    const big = createPasswordHasher({ memoryKiB: 524288 });
    expect(big.needsRehash(stored('m=524288,t=2,p=1'))).toBe(false);
    expect(big.needsRehash(stored('m=524289,t=2,p=1'))).toBe(true);
  });

  it('rejects t above the ceiling without running argon2 at that cost', async () => {
    const hasher = createPasswordHasher();
    await expect(hasher.verify(stored('m=19456,t=17,p=1'), PW)).resolves.toBe(false);
    expect(state.calls).toEqual([{ memory: 19456, passes: 2, parallelism: 1 }]);
  });
});

describe('stored ceilings', () => {
  it('rejects a hash above the default passes ceiling, accepts it with maxStoredPasses', async () => {
    const h = await createPasswordHasher({ passes: 32 }).hash(PW);
    await expect(createPasswordHasher().verify(h, PW)).resolves.toBe(false);
    const lowered = createPasswordHasher({ maxStoredPasses: 32 });
    await expect(lowered.verify(h, PW)).resolves.toBe(true);
    expect(state.calls.at(-1)).toMatchObject({ passes: 32 });
    expect(lowered.needsRehash(h)).toBe(false);
  });

  it('rejects a hash above the default memory ceiling unless maxStoredMemoryKiB covers it', () => {
    const h = stored('m=524288,t=2,p=1');
    expect(createPasswordHasher().needsRehash(h)).toBe(true);
    expect(createPasswordHasher({ maxStoredMemoryKiB: 524288 }).needsRehash(h)).toBe(false);
    expect(createPasswordHasher({ maxStoredMemoryKiB: 524287 }).needsRehash(h)).toBe(true);
  });

  it('does not run argon2 at the stored cost above the default memory ceiling', async () => {
    await expect(createPasswordHasher().verify(stored('m=524288,t=2,p=1'), PW)).resolves.toBe(false);
    expect(state.calls).toEqual([{ memory: 19456, passes: 2, parallelism: 1 }]);
  });
});

describe('constant-cost false paths', () => {
  const p1 = { id: 'p1', secret: secret(1) };

  it('verifyDummy runs argon2 once with current params and resolves false', async () => {
    const hasher = createPasswordHasher({ passes: 3 });
    await expect(hasher.verifyDummy('x')).resolves.toBe(false);
    expect(state.calls).toEqual([{ memory: 19456, passes: 3, parallelism: 1 }]);
  });

  it('verifyDummy still does the work for an invalid password', async () => {
    const hasher = createPasswordHasher({ peppers: [p1] });
    await expect(hasher.verifyDummy('' as string)).resolves.toBe(false);
    await expect(hasher.verifyDummy('y')).resolves.toBe(false);
    expect(state.calls).toHaveLength(2);
  });

  it('malformed, unknown pv, rejected unpeppered, pv without peppers and invalid password each run argon2 once', async () => {
    const plainHash = await createPasswordHasher().hash(PW);
    const pepperedHash = await createPasswordHasher({ peppers: [p1] }).hash(PW);
    const cases: [ReturnType<typeof createPasswordHasher>, unknown, unknown][] = [
      [createPasswordHasher(), 'not a hash', PW],
      [createPasswordHasher({ peppers: [{ id: 'p9', secret: secret(9) }] }), pepperedHash, PW],
      [createPasswordHasher({ peppers: [p1] }), plainHash, PW],
      [createPasswordHasher(), pepperedHash, PW],
      [createPasswordHasher(), plainHash, ''],
      [createPasswordHasher(), plainHash, 'a'.repeat(1025)],
    ];
    for (const [hasher, hash, password] of cases) {
      state.calls = [];
      await expect(hasher.verify(hash as string, password as string)).resolves.toBe(false);
      expect(state.calls).toEqual([{ memory: 19456, passes: 2, parallelism: 1 }]);
    }
  });
});

describe('defaultConcurrency', () => {
  it.each([
    [10, undefined, 3],
    [2, undefined, 2],
    [1, undefined, 1],
    [16, '8', 7],
    [16, '1', 1],
    [512, '1024', 256],
    [8, 'abc', 3],
    [8, '0', 3],
    [8, '-4', 3],
    [8, '2.5', 3],
    [8, '', 3],
  ])('cores %i, UV_THREADPOOL_SIZE %s -> %i', (cores, env, expected) => {
    expect(defaultConcurrency(cores, env)).toBe(expected);
  });
});

describe('concurrency and errors', () => {
  it('defaults maxConcurrency to defaultConcurrency()', async () => {
    const expected = defaultConcurrency(os.availableParallelism(), process.env.UV_THREADPOOL_SIZE);
    const hasher = createPasswordHasher();
    await Promise.all(Array.from({ length: expected + 3 }, () => hasher.hash(PW)));
    expect(state.maxInFlight).toBe(expected);
  });

  it('reads UV_THREADPOOL_SIZE as an own variable of the environment', async () => {
    const saved = process.env.UV_THREADPOOL_SIZE;
    const proto = Object.prototype as Record<string, unknown>;
    vi.spyOn(os, 'availableParallelism').mockReturnValue(16);
    delete process.env.UV_THREADPOOL_SIZE;
    proto.UV_THREADPOOL_SIZE = '1024';
    try {
      const hasher = createPasswordHasher();
      await Promise.all(Array.from({ length: 8 }, () => hasher.hash(PW)));
    } finally {
      delete proto.UV_THREADPOOL_SIZE;
      if (saved !== undefined) process.env.UV_THREADPOOL_SIZE = saved;
    }
    expect(state.maxInFlight).toBe(3);
  });

  it('caps in-flight argon2 calls at maxConcurrency', async () => {
    const hasher = createPasswordHasher({ maxConcurrency: 2 });
    const hashes = await Promise.all(Array.from({ length: 5 }, () => hasher.hash(PW)));
    expect(hashes).toHaveLength(5);
    expect(state.maxInFlight).toBe(2);
  });

  it('queues without a limit by default', async () => {
    state.instant = true;
    const hasher = createPasswordHasher({ maxConcurrency: 1 });
    const all = await Promise.all(Array.from({ length: 10_000 }, () => hasher.verifyDummy(PW)));
    expect(all).toHaveLength(10_000);
    expect(state.maxInFlight).toBe(1);
  });

  // One of them refusing in another way would tell known users from unknown ones.
  it('a full queue refuses every kind of call with the same error, and never as a wrong password', async () => {
    const hasher = createPasswordHasher({ maxConcurrency: 1, maxQueue: 1 });
    const h = await hasher.hash(PW);
    const busy = [hasher.verify(h, PW), hasher.verify(h, PW)]; // one runs, one waits
    const refused = await Promise.allSettled([
      hasher.hash(PW),
      hasher.verify(h, PW),
      hasher.verify(h, 'wrong'),
      hasher.verify('not a hash', PW),
      hasher.verifyDummy(PW),
    ]);
    for (const r of refused) {
      expect(r.status).toBe('rejected');
      const { reason } = r as PromiseRejectedResult;
      expect(reason).toBeInstanceOf(PasswordQueueFullError);
      expect(reason).toMatchObject({
        name: 'PasswordQueueFullError',
        message: 'password hash queue is full',
      });
    }
    expect(await Promise.all(busy)).toEqual([true, true]);
    expect(await hasher.verify(h, PW)).toBe(true);
  });

  it('propagates argon2 errors from verify and recovers', async () => {
    const hasher = createPasswordHasher({ maxConcurrency: 1 });
    const h = await hasher.hash(PW);
    const err = new Error('Memory allocation failed');
    state.failNext = err;
    await expect(hasher.verify(h, PW)).rejects.toBe(err);
    await expect(hasher.verify(h, PW)).resolves.toBe(true);
  });

  it('propagates argon2 errors from the dummy path', async () => {
    const hasher = createPasswordHasher();
    const err = new Error('Memory allocation failed');
    state.failNext = err;
    await expect(hasher.verify('bad', PW)).rejects.toBe(err);
  });

  it('compares tags in constant time', async () => {
    const spy = vi.spyOn(crypto, 'timingSafeEqual');
    const hasher = createPasswordHasher();
    await hasher.verify(await hasher.hash(PW), PW);
    expect(spy).toHaveBeenCalledTimes(1);
  });
});

describe('createPasswordHasher under Array species pollution', () => {
  it('still resolves the current pepper and rejects two or zero explicit currents', async () => {
    const p1 = { id: 'p1', secret: secret(1) };
    const p2 = { id: 'p2', secret: secret(2), current: true };
    const runs = underSpeciesPollution(() => createPasswordHasher({ peppers: [p1, p2] }));
    for (const r of runs) {
      expect('value' in r).toBe(true);
      if ('value' in r) expect(await r.value.hash('correct horse battery')).toContain(',pv=p2$');
    }
    const bad = [
      [p1, { ...p2, id: 'p3' }, p2],
      [p1, { ...p2, current: false }],
    ];
    for (const peppers of bad) {
      for (const r of underSpeciesPollution(() => createPasswordHasher({ peppers }))) {
        expect('error' in r && (r.error as Error).message).toBe('invalid password hasher options');
      }
    }
  });
});

describe('PasswordHasherOptions types', () => {
  it('accepts readonly (as const) peppers (checked by tsc)', async () => {
    const peppers = [
      { id: 'p1', secret: secret(1) },
      { id: 'p2', secret: secret(2), current: true },
    ] as const;
    const hasher = createPasswordHasher({ peppers });
    expect(await hasher.hash('correct horse battery')).toContain(',pv=p2$');
  });
});
