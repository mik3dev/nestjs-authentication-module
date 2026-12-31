import crypto, { randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { EnvelopeError } from './errors';
import { generateKek, parseKeyring, type KekInput } from './kek';
import { xwingKeyPair } from './xwing';

const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const aes = (id: string, extra: object = {}): Record<string, unknown> => ({
  id,
  mode: 'aes-kw',
  key: randomBytes(32),
  ...extra,
});
const OPTIONS_MESSAGE = 'invalid envelope options';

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

/** The error `fn` throws; fails the test when it does not throw. */
function thrown(fn: () => unknown): Error {
  try {
    fn();
  } catch (e) {
    return e as Error;
  }
  throw new Error('expected a throw');
}

function rejects(keks: unknown, secret?: string): void {
  let message = '';
  try {
    parseKeyring(keks);
  } catch (e) {
    message = (e as Error).message;
  }
  expect(message).toBe(OPTIONS_MESSAGE);
  if (secret) expect(message).not.toContain(secret);
}

describe('parseKeyring', () => {
  it('accepts aes-kw, xwing secret and xwing public KEKs', () => {
    const pair = generateKek('xwing');
    const ring = parseKeyring([
      aes('a', { current: true }),
      { id: 'x', mode: 'xwing', secretKey: pair.secretKey },
      { id: 'p', mode: 'xwing', publicKey: generateKek('xwing').publicKey },
    ]);
    expect(ring.current.id).toBe('a');
    expect([...ring.byId.keys()]).toEqual(['a', 'x', 'p']);
    const x = ring.byId.get('x');
    expect(x?.mode === 'xwing' && x.decap !== undefined).toBe(true);
    const p = ring.byId.get('p');
    expect(p?.mode === 'xwing' && p.decap === undefined).toBe(true);
  });

  it('treats Uint8Array and base64url string inputs the same', () => {
    const key = randomBytes(32);
    const seed = randomBytes(32);
    const other = generateKek('xwing').publicKey;
    const fromBytes = parseKeyring([
      { id: 'a', mode: 'aes-kw', key, current: true },
      { id: 'x', mode: 'xwing', secretKey: seed },
      { id: 'p', mode: 'xwing', publicKey: Buffer.from(other, 'base64url') },
    ]);
    const fromStrings = parseKeyring([
      { id: 'a', mode: 'aes-kw', key: b64u(key), current: true },
      { id: 'x', mode: 'xwing', secretKey: b64u(seed) },
      { id: 'p', mode: 'xwing', publicKey: other },
    ]);
    const a1 = fromBytes.byId.get('a');
    const a2 = fromStrings.byId.get('a');
    expect(a1?.mode === 'aes-kw' && a2?.mode === 'aes-kw' && a1.key.equals(a2.key)).toBe(true);
    const x1 = fromBytes.byId.get('x');
    const x2 = fromStrings.byId.get('x');
    expect(x1?.mode === 'xwing' && x2?.mode === 'xwing' && x1.encap.pkX.equals(x2.encap.pkX)).toBe(
      true,
    );
    const p1 = fromBytes.byId.get('p');
    const p2 = fromStrings.byId.get('p');
    expect(p1?.mode === 'xwing' && p2?.mode === 'xwing' && p1.encap.pkX.equals(p2.encap.pkX)).toBe(
      true,
    );
  });

  it('accepts a public-key KEK as current (seal-only)', () => {
    const { publicKey } = generateKek('xwing');
    const ring = parseKeyring([{ id: 'p', mode: 'xwing', publicKey, current: true }]);
    expect(ring.current.id).toBe('p');
  });

  it('copies key bytes (caller mutation does not change the ring)', () => {
    const key = randomBytes(32);
    const copy = Buffer.from(key);
    const ring = parseKeyring([{ id: 'a', mode: 'aes-kw', key, current: true }]);
    key.fill(0);
    const a = ring.current;
    expect(a.mode === 'aes-kw' && a.key.equals(copy)).toBe(true);
  });

  it('rejects a non-array, an empty array and holes', () => {
    rejects(undefined);
    rejects(null);
    rejects({});
    rejects('x');
    rejects([]);
    // eslint-disable-next-line no-sparse-arrays
    rejects([aes('a', { current: true }), , aes('b')]);
    rejects([null]);
    rejects(['a']);
  });

  it('rejects a hole even when Object.prototype has that index', () => {
    const proto = Object.prototype as Record<string, unknown>;
    // Strings only: what a JSON prototype pollution can plant.
    proto['0'] = aes('evil', { key: b64u(randomBytes(32)), current: true });
    let error: unknown;
    try {
      parseKeyring(new Array(1));
    } catch (e) {
      error = e;
    } finally {
      delete proto['0'];
    }
    expect((error as Error | undefined)?.message).toBe(OPTIONS_MESSAGE);
  });

  it('maps a Proxy entry that throws only for secretKey to the constant message', () => {
    const entry = { id: 'a', mode: 'xwing', ...generateKek('xwing'), current: true };
    const trap = new Proxy(entry, {
      getOwnPropertyDescriptor(target, key) {
        if (key === 'secretKey') throw new Error('trap detail');
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
    });
    rejects([trap]);
  });

  it('accepts up to 64 KEKs and rejects more', () => {
    const ring = (n: number): Record<string, unknown>[] =>
      Array.from({ length: n }, (_, i) => aes(`k${i}`, i === 0 ? { current: true } : {}));
    expect(parseKeyring(ring(64)).byId.size).toBe(64);
    rejects(ring(65));
  });

  it('rejects a Proxy that reports a short length, then a long one', () => {
    const target = Array.from({ length: 65 }, (_, i) => aes(`k${i}`, i === 0 ? { current: true } : {}));
    let reads = 0;
    rejects(
      new Proxy(target, {
        get: (t, k, r) => (k === 'length' && reads++ === 0 ? 1 : Reflect.get(t, k, r)),
      }),
    );
  });

  it('rejects a huge length before copying it', () => {
    const start = Date.now();
    rejects(new Array(2 ** 32 - 1));
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it('requires exactly one current: true', () => {
    rejects([aes('a'), aes('b')]);
    rejects([aes('a', { current: true }), aes('b', { current: true })]);
    rejects([aes('a')]);
  });

  it('rejects a current that is not a boolean', () => {
    for (const current of [1, 0, 'true', 'false', null, {}]) {
      rejects([aes('a', { current }), aes('b', { current: true })]);
    }
    // `false` is the same as leaving it out: a ring still needs one current KEK.
    rejects([aes('a', { current: false })]);
    const ring = parseKeyring([aes('a', { current: false }), aes('b', { current: true })]);
    expect(ring.current.id).toBe('b');
  });

  it('rejects duplicate ids and bad ids', () => {
    rejects([aes('a', { current: true }), aes('a')]);
    for (const id of ['', 'a.b', 'a b', 'a'.repeat(33), 'é', 1, undefined, null]) {
      rejects([aes('x', { current: true }), { ...aes('y'), id }]);
    }
  });

  it('rejects unknown mode', () => {
    rejects([{ ...aes('a', { current: true }), mode: 'rsa' }]);
    rejects([{ ...aes('a', { current: true }), mode: undefined }]);
  });

  it('rejects unknown own string and symbol keys, even undefined-valued', () => {
    rejects([aes('a', { current: true, extra: 1 })]);
    rejects([aes('a', { current: true, extra: undefined })]);
    rejects([aes('a', { current: true, [Symbol('s')]: 1 })]);
    rejects([aes('a', { current: true, [Symbol('s')]: undefined })]);
    // key names of the other variants are unknown for this one
    rejects([aes('a', { current: true, secretKey: randomBytes(32) })]);
    rejects([
      { id: 'x', mode: 'xwing', secretKey: generateKek('xwing').secretKey, key: undefined, current: true },
    ]);
  });

  it('reads option fields as own properties only (inherited values are ignored)', () => {
    const { secretKey, publicKey } = generateKek('xwing');
    const inherit = (proto: object, own: object): object => Object.assign(Object.create(proto), own);
    rejects([inherit({ key: randomBytes(32) }, { id: 'a', mode: 'aes-kw', current: true })]);
    rejects([inherit({ secretKey }, { id: 'x', mode: 'xwing', current: true })]);
    rejects([inherit({ publicKey }, { id: 'x', mode: 'xwing', current: true })]);
    rejects([inherit({ id: 'a' }, { mode: 'aes-kw', key: randomBytes(32), current: true })]);
    rejects([inherit({ mode: 'aes-kw' }, { id: 'a', key: randomBytes(32), current: true })]);
    rejects([inherit({ current: true }, { id: 'a', mode: 'aes-kw', key: randomBytes(32) })]);
  });

  it('stores an aes-kw key in its own 32-byte allocation (not the shared pool)', () => {
    for (const key of [randomBytes(32), b64u(randomBytes(32))]) {
      const ring = parseKeyring([{ id: 'a', mode: 'aes-kw', key, current: true }]);
      const a = ring.current;
      expect(a.mode).toBe('aes-kw');
      if (a.mode === 'aes-kw') expect(a.key.buffer.byteLength).toBe(32);
    }
  });

  it('checks key lengths on its own copy (a Uint8Array subclass lying about byteLength fails)', () => {
    class Lying extends Uint8Array {
      override get byteLength(): number {
        return 32;
      }
    }
    class LyingLength extends Uint8Array {
      override get length(): number {
        return 32;
      }
      override get byteLength(): number {
        return 32;
      }
    }
    for (const Ctor of [Lying, LyingLength]) {
      const short = new Ctor(16);
      expect(short.byteLength).toBe(32);
      rejects([{ id: 'a', mode: 'aes-kw', key: short, current: true }]);
      rejects([{ id: 'x', mode: 'xwing', secretKey: new Ctor(16), current: true }]);
    }
  });

  it('requires a real Uint8Array (internal slot): spoofed array-likes and Proxies fail', () => {
    const spoof = (len: number, extra: PropertyDescriptorMap = {}): unknown =>
      Object.create(Uint8Array.prototype, {
        [Symbol.iterator]: { value: undefined },
        length: { value: len },
        0: { value: 1 },
        ...extra,
      });
    const tagged = spoof(32, { [Symbol.toStringTag]: { value: 'Uint8Array' } });
    const revoked = (): object => {
      const { proxy, revoke } = Proxy.revocable(randomBytes(32), {});
      revoke();
      return proxy;
    };
    expect(spoof(32) instanceof Uint8Array).toBe(true);
    expect(Object.prototype.toString.call(tagged)).toBe('[object Uint8Array]');
    for (const v of [spoof(32), tagged, revoked(), new Proxy(randomBytes(32), {})]) {
      rejects([{ id: 'a', mode: 'aes-kw', key: v, current: true }]);
      rejects([{ id: 'x', mode: 'xwing', secretKey: v, current: true }]);
    }
    rejects([{ id: 'x', mode: 'xwing', publicKey: spoof(1216), current: true }]);
    rejects([{ id: 'a', mode: 'aes-kw', key: new Uint8ClampedArray(32).fill(1), current: true }]);
    rejects([{ id: 'a', mode: 'aes-kw', key: new DataView(randomBytes(32).buffer), current: true }]);
    // A real Uint8Array over a detached buffer: the copy throws, mapped to the constant message.
    const detached = new Uint8Array(32).fill(1);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    rejects([{ id: 'a', mode: 'aes-kw', key: detached, current: true }]);
  });

  it('accepts a real Buffer, Uint8Array and a Uint8Array subarray view', () => {
    const backing = randomBytes(48);
    for (const key of [randomBytes(32), new Uint8Array(randomBytes(32)), backing.subarray(8, 40)]) {
      const a = parseKeyring([{ id: 'a', mode: 'aes-kw', key, current: true }]).current;
      expect(a.mode === 'aes-kw' && a.key.equals(key)).toBe(true);
    }
    const view = new Uint8Array(backing.buffer, backing.byteOffset + 4, 32);
    const a = parseKeyring([{ id: 'a', mode: 'aes-kw', key: view, current: true }]).current;
    expect(a.mode === 'aes-kw' && a.key.equals(view)).toBe(true);
  });

  it('maps a Proxy keks array whose index getter throws to the constant message', () => {
    const keks = new Proxy([aes('a', { current: true })], {
      get(target, key, receiver) {
        if (key === '0') throw new Error('index detail');
        return Reflect.get(target, key, receiver);
      },
    });
    rejects(keks);
  });

  it('maps a Proxy keks array whose length trap throws to the constant message', () => {
    const keks = new Proxy([aes('a', { current: true })], {
      get(target, key, receiver) {
        if (key === 'length') throw new Error('length detail');
        return Reflect.get(target, key, receiver);
      },
    });
    rejects(keks);
  });

  it('keeps own entry values when Object.prototype has accessors or non-writable fields', () => {
    const key = randomBytes(32);
    Object.defineProperty(Object.prototype, 'key', {
      get: () => Buffer.alloc(32, 7),
      set: () => {},
      configurable: true,
    });
    Object.defineProperty(Object.prototype, 'current', { value: true, writable: false, configurable: true });
    try {
      const ring = parseKeyring([
        { id: 'a', mode: 'aes-kw', key, current: true },
        { id: 'b', mode: 'aes-kw', key: randomBytes(32) },
      ]);
      expect(ring.current.id).toBe('a');
      const a = ring.current;
      expect(a.mode === 'aes-kw' && a.key.equals(key)).toBe(true);
    } finally {
      delete (Object.prototype as Record<string, unknown>).key;
      delete (Object.prototype as Record<string, unknown>).current;
    }
  });

  it('maps a throwing Proxy trap or getter on a KEK entry to the constant message', () => {
    const trap = new Proxy(
      { id: 'a', mode: 'aes-kw', key: randomBytes(32), current: true },
      {
        ownKeys: () => {
          throw new Error('trap detail');
        },
      },
    );
    rejects([trap]);
    const getter = {
      id: 'a',
      mode: 'aes-kw',
      current: true,
      get key(): never {
        throw new Error('getter detail');
      },
    };
    rejects([getter]);
  });

  it('maps an X-Wing key generation failure to the constant message', () => {
    const spy = vi.spyOn(crypto, 'createPrivateKey').mockImplementation(() => {
      throw new Error('OpenSSL internal detail');
    });
    try {
      rejects([{ id: 'x', mode: 'xwing', secretKey: randomBytes(32), current: true }]);
    } finally {
      spy.mockRestore();
    }
  });

  it('rejects an X-Wing public key with a non-canonical X25519 part', () => {
    const pk = Buffer.from(generateKek('xwing').publicKey, 'base64url');
    pk[1215] = (pk[1215] as number) | 0x80;
    rejects([{ id: 'x', mode: 'xwing', publicKey: pk, current: true }]);
  });

  it('rejects both secretKey and publicKey, and neither', () => {
    const { secretKey, publicKey } = generateKek('xwing');
    rejects([{ id: 'x', mode: 'xwing', secretKey, publicKey, current: true }]);
    rejects([{ id: 'x', mode: 'xwing', current: true }]);
    rejects([{ id: 'a', mode: 'aes-kw', current: true }]);
  });

  it('rejects wrong key lengths and types', () => {
    for (const len of [0, 16, 31, 33, 64]) {
      rejects([{ id: 'a', mode: 'aes-kw', key: randomBytes(len), current: true }]);
      rejects([{ id: 'a', mode: 'aes-kw', key: b64u(randomBytes(len)), current: true }]);
      rejects([{ id: 'x', mode: 'xwing', secretKey: randomBytes(len), current: true }]);
    }
    const pk = Buffer.from(generateKek('xwing').publicKey, 'base64url');
    rejects([{ id: 'x', mode: 'xwing', publicKey: pk.subarray(0, 1215), current: true }]);
    rejects([{ id: 'x', mode: 'xwing', publicKey: Buffer.concat([pk, Buffer.alloc(1)]), current: true }]);
    rejects([{ id: 'a', mode: 'aes-kw', key: 42, current: true }]);
    rejects([{ id: 'a', mode: 'aes-kw', key: [1, 2, 3], current: true }]);
  });

  it('rejects an all-zero aes-kw key and an all-zero X-Wing seed (Buffer, Uint8Array, base64url)', () => {
    const zero = Buffer.alloc(32);
    for (const v of [zero, new Uint8Array(32), b64u(zero)]) {
      rejects([{ id: 'a', mode: 'aes-kw', key: v, current: true }]);
      rejects([{ id: 'x', mode: 'xwing', secretKey: v, current: true }]);
    }
    // One non-zero byte is enough to pass the check.
    const one = Buffer.alloc(32);
    one[31] = 1;
    expect(() => parseKeyring([{ id: 'a', mode: 'aes-kw', key: one, current: true }])).not.toThrow();
  });

  it('the all-zero check does not use the (pollutable) Uint8Array iterator', () => {
    const iterator = Uint8Array.prototype[Symbol.iterator];
    Uint8Array.prototype[Symbol.iterator] = function* () {
      yield 1;
    } as unknown as typeof iterator;
    try {
      rejects([{ id: 'a', mode: 'aes-kw', key: Buffer.alloc(32), current: true }]);
    } finally {
      Uint8Array.prototype[Symbol.iterator] = iterator;
    }
  });

  it('rejects an invalid X-Wing public key (right length, bad content)', () => {
    rejects([{ id: 'x', mode: 'xwing', publicKey: Buffer.alloc(1216, 0xff), current: true }]);
  });

  it('rejects non-canonical base64url without echoing the value', () => {
    const key = randomBytes(32);
    const canonical = b64u(key);
    expect(canonical).toHaveLength(43);
    const lastIdx = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.indexOf(
      canonical[42] as string,
    );
    // 32 bytes leave 2 spare bits: set one so the encoding is non-canonical
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const tweaked = canonical.slice(0, 42) + alphabet[lastIdx ^ 1];
    const variants = [
      canonical + '=',
      tweaked,
      canonical.replace(/[-_]/g, '+'),
      canonical + 'A',
      canonical.slice(0, 42),
      ` ${canonical}`,
      `${canonical}\n`,
      Buffer.from(key).toString('base64'),
    ].filter((v) => v !== canonical);
    for (const v of variants) {
      rejects([{ id: 'a', mode: 'aes-kw', key: v, current: true }], v);
    }
    const slashy = Buffer.from([0xfb, 0xff, 0xbf, ...randomBytes(29)]);
    const std = slashy.toString('base64');
    expect(std).toMatch(/[+/]/);
    rejects([{ id: 'a', mode: 'aes-kw', key: std, current: true }], std);
  });

  it('rejects equal key material under two ids', () => {
    const key = randomBytes(32);
    rejects([
      { id: 'a', mode: 'aes-kw', key, current: true },
      { id: 'b', mode: 'aes-kw', key: b64u(key) },
    ]);
    const seed = randomBytes(32);
    const { publicKey } = xwingKeyPair(seed);
    rejects([
      { id: 'a', mode: 'aes-kw', key: randomBytes(32), current: true },
      { id: 'x', mode: 'xwing', secretKey: seed },
      { id: 'p', mode: 'xwing', publicKey },
    ]);
    rejects([
      { id: 'x', mode: 'xwing', secretKey: seed, current: true },
      { id: 'y', mode: 'xwing', secretKey: b64u(seed) },
    ]);
  });

  it('error messages never contain key material', () => {
    const key = b64u(randomBytes(32));
    const e = thrown(() => parseKeyring([{ id: 'a', mode: 'aes-kw', key, extra: 1, current: true }]));
    expect(e.message).toBe(OPTIONS_MESSAGE);
    expect(e.message).not.toContain(key);
    expect(e.stack ?? '').not.toContain(key);
  });

  it('is not an EnvelopeError (that class is for open failures)', () => {
    const e = thrown(() => parseKeyring([]));
    expect(e).toBeInstanceOf(Error);
    expect(e).not.toBeInstanceOf(EnvelopeError);
  });
});

describe('parseKeyring under Array species pollution', () => {
  it('still enforces exactly one current KEK', () => {
    const one = [aes('a'), aes('b', { current: true })];
    const two = [aes('a', { current: true }), aes('b', { current: true })];
    const none = [aes('a'), aes('b')];
    for (const r of underSpeciesPollution(() => parseKeyring(one).current.id)) {
      expect(r).toEqual({ value: 'b' });
    }
    for (const keks of [two, none]) {
      for (const r of underSpeciesPollution(() => parseKeyring(keks))) {
        expect('error' in r && (r.error as Error).message).toBe(OPTIONS_MESSAGE);
      }
    }
  });
});

describe('generateKek', () => {
  it('aes-kw returns a canonical 32-byte base64url key that parses', () => {
    const k = generateKek('aes-kw');
    expect(Object.keys(k)).toEqual(['key']);
    expect(Buffer.from(k.key, 'base64url')).toHaveLength(32);
    expect(Buffer.from(k.key, 'base64url').toString('base64url')).toBe(k.key);
    expect(() => parseKeyring([{ id: 'a', mode: 'aes-kw', key: k.key, current: true }])).not.toThrow();
    expect(generateKek('aes-kw').key).not.toBe(k.key);
  });

  it('xwing returns a seed and matching public key that round-trip through parseKeyring', () => {
    const k = generateKek('xwing');
    expect(Object.keys(k).sort()).toEqual(['publicKey', 'secretKey']);
    expect(Buffer.from(k.secretKey, 'base64url')).toHaveLength(32);
    expect(Buffer.from(k.publicKey, 'base64url')).toHaveLength(1216);
    const full = parseKeyring([{ id: 'x', mode: 'xwing', secretKey: k.secretKey, current: true }]);
    const pub = parseKeyring([{ id: 'x', mode: 'xwing', publicKey: k.publicKey, current: true }]);
    const f = full.current;
    const p = pub.current;
    expect(f.mode === 'xwing' && p.mode === 'xwing' && f.encap.pkX.equals(p.encap.pkX)).toBe(true);
  });

  it('throws a constant error for an unknown mode', () => {
    for (const mode of ['nope', '', undefined, null, 1]) {
      expect(() => generateKek(mode as never)).toThrow(OPTIONS_MESSAGE);
    }
  });

  it('KekInput type accepts the three shapes', () => {
    const inputs: KekInput[] = [
      { id: 'a', mode: 'aes-kw', key: 'x', current: true },
      { id: 'b', mode: 'xwing', secretKey: 'x' },
      { id: 'c', mode: 'xwing', publicKey: 'x' },
    ];
    expect(inputs).toHaveLength(3);
  });

  it('KekInput type rejects mixed shapes (checked by tsc)', () => {
    const pair = generateKek('xwing');
    const aesKey = generateKek('aes-kw').key;
    const bad: unknown[] = [
      // @ts-expect-error -- spreading generateKek('xwing') carries both secretKey and publicKey
      { id: 'x', mode: 'xwing', ...pair, current: true } satisfies KekInput,
      // @ts-expect-error -- xwing takes secretKey or publicKey, never both
      { id: 'x', mode: 'xwing', secretKey: pair.secretKey, publicKey: pair.publicKey } satisfies KekInput,
      // @ts-expect-error -- aes-kw takes no secretKey
      { id: 'a', mode: 'aes-kw', key: aesKey, secretKey: pair.secretKey } satisfies KekInput,
      // @ts-expect-error -- aes-kw takes no publicKey
      { id: 'a', mode: 'aes-kw', key: aesKey, publicKey: pair.publicKey } satisfies KekInput,
      // @ts-expect-error -- xwing takes no key
      { id: 'x', mode: 'xwing', secretKey: pair.secretKey, key: aesKey } satisfies KekInput,
      // @ts-expect-error -- xwing takes no key
      { id: 'x', mode: 'xwing', publicKey: pair.publicKey, key: aesKey } satisfies KekInput,
    ];
    // and the runtime agrees
    for (const entry of bad) rejects([entry]);
  });

  it('generateKek accepts a union mode (checked by tsc)', () => {
    const modes: ('aes-kw' | 'xwing')[] = ['aes-kw', 'xwing'];
    for (const mode of modes) {
      const k: { key: string } | { secretKey: string; publicKey: string } = generateKek(mode);
      expect('key' in k ? k.key : k.secretKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    }
  });
});
