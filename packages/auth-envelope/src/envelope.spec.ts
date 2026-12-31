import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createEnvelope, type Envelope } from './envelope';
import { EnvelopeError } from './errors';
import { generateKek, type KekInput } from './kek';

const CONTEXT = 'pepper:p1';
const OPEN_FAILED = 'envelope open failed';
const OPTIONS_MESSAGE = 'invalid envelope options';
const MODES = ['aes-kw', 'xwing'] as const;
type Mode = (typeof MODES)[number];

function kek(mode: Mode, id: string, current = false): KekInput {
  const base = current ? { current: true as const } : {};
  return mode === 'aes-kw'
    ? { id, mode, key: generateKek('aes-kw').key, ...base }
    : { id, mode, secretKey: generateKek('xwing').secretKey, ...base };
}

async function expectOpenFails(env: Envelope, sealed: string, ...rest: [string?]): Promise<void> {
  const context = rest.length === 0 ? CONTEXT : rest[0];
  let error: unknown;
  try {
    await env.open(sealed, context as string);
  } catch (e) {
    error = e;
  }
  expect(error).toBeInstanceOf(EnvelopeError);
  expect((error as Error).message).toBe(OPEN_FAILED);
  expect((error as Error).cause).toBeUndefined();
}

async function caught(fn: () => unknown): Promise<Error> {
  try {
    await fn();
  } catch (e) {
    return e as Error;
  }
  throw new Error('expected a throw');
}

const fields = (s: string): string[] => s.split('.');
const join = (f: string[]): string => f.join('.');
function flipByte(field: string, index = 0): string {
  const b = Buffer.from(field, 'base64url');
  b[index] = (b[index] as number) ^ 0x01;
  return b.toString('base64url');
}

describe('createEnvelope options', () => {
  it('rejects bad options with one constant message', async () => {
    const good = [kek('aes-kw', 'a', true)];
    const bad: unknown[] = [
      undefined,
      null,
      'keks',
      [],
      {},
      { keks: [] },
      { keks: good, extra: 1 },
      { keks: good, extra: undefined },
      { keks: good, [Symbol('x')]: 1 },
      { keks: [kek('aes-kw', 'a')] },
    ];
    for (const options of bad) {
      const e = await caught(() => createEnvelope(options as never));
      expect(e).toBeInstanceOf(Error);
      expect(e.message).toBe(OPTIONS_MESSAGE);
    }
  });

  it('never puts key strings in the factory error', async () => {
    const key = generateKek('aes-kw').key;
    const e = await caught(() =>
      createEnvelope({ keks: [{ id: 'a', mode: 'aes-kw', key: `${key}x`, current: true }] }),
    );
    expect(e.message).toBe(OPTIONS_MESSAGE);
    expect(e.message).not.toContain(key);
    expect(String(e.stack)).not.toContain(key);
  });

  it('reads keks as an own property only (Object.prototype pollution is ignored)', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.keks = [kek('aes-kw', 'a', true)];
    try {
      const e = await caught(() => createEnvelope({} as never));
      expect(e.message).toBe(OPTIONS_MESSAGE);
    } finally {
      delete proto.keks;
    }
  });

  it('maps a revoked Proxy as the options or as keks to the constant message', async () => {
    const revoked = (): object => {
      const { proxy, revoke } = Proxy.revocable({}, {});
      revoke();
      return proxy;
    };
    for (const options of [revoked(), { keks: revoked() }]) {
      const e = await caught(() => createEnvelope(options as never));
      expect(e.message).toBe(OPTIONS_MESSAGE);
    }
  });

  it('maps a throwing ownKeys trap to the constant message', async () => {
    const trap = new Proxy(
      { keks: [kek('aes-kw', 'a', true)] },
      {
        ownKeys: () => {
          throw new Error('trap detail');
        },
      },
    );
    const e = await caught(() => createEnvelope(trap));
    expect(e.message).toBe(OPTIONS_MESSAGE);
  });

  it('maps a throwing keks getter to the constant message', async () => {
    const options = {
      get keks(): never {
        throw new Error('getter detail');
      },
    };
    const e = await caught(() => createEnvelope(options));
    expect(e.message).toBe(OPTIONS_MESSAGE);
  });

  it('returns a frozen envelope', () => {
    const env = createEnvelope({ keks: [kek('aes-kw', 'a', true)] });
    expect(Object.isFrozen(env)).toBe(true);
  });
});

describe.each(MODES)('round trip (%s)', (mode) => {
  const env = createEnvelope({ keks: [kek(mode, 'k1', true)] });

  it('seals and opens strings and bytes', async () => {
    const text = 'secret ünïcødé 🔑';
    const s1 = await env.seal(text, CONTEXT);
    expect(s1.startsWith(`v1.${mode}.k1.`)).toBe(true);
    expect((await env.open(s1, CONTEXT)).toString('utf8')).toBe(text);
    const bytes = randomBytes(100);
    const s2 = await env.seal(bytes, CONTEXT);
    expect((await env.open(s2, CONTEXT)).equals(bytes)).toBe(true);
  });

  it('handles 1 B and 65536 B plaintexts', async () => {
    for (const size of [1, 65536]) {
      const pt = randomBytes(size);
      const opened = await env.open(await env.seal(pt, CONTEXT), CONTEXT);
      expect(opened.equals(pt)).toBe(true);
    }
    const max = 'a'.repeat(65536);
    expect((await env.open(await env.seal(max, CONTEXT), CONTEXT)).toString()).toBe(max);
  });

  it('opens a plaintext given as a Uint8Array view', async () => {
    const backing = randomBytes(64);
    const view = new Uint8Array(backing.buffer, backing.byteOffset + 8, 16);
    const opened = await env.open(await env.seal(view, CONTEXT), CONTEXT);
    expect(opened.equals(backing.subarray(8, 24))).toBe(true);
  });

  it('rejects empty and oversized plaintexts with RangeError', async () => {
    for (const pt of ['', new Uint8Array(0), randomBytes(65537), 'a'.repeat(65537), 'é'.repeat(32769)]) {
      const e = await caught(() => env.seal(pt, CONTEXT));
      expect(e).toBeInstanceOf(RangeError);
    }
  });

  it('rejects a lone surrogate and non-string, non-bytes plaintexts with TypeError', async () => {
    for (const pt of ['ab\uD800cd', '\uDC00', 42, null, undefined, {}, [1, 2]]) {
      const e = await caught(() => env.seal(pt as never, CONTEXT));
      expect(e).toBeInstanceOf(TypeError);
    }
  });

  it('rejects a bad context: TypeError on seal, EnvelopeError on open', async () => {
    const sealed = await env.seal('x', CONTEXT);
    for (const context of ['', 'a'.repeat(257), 'a\nb', 'café', '\u007f', 42, undefined]) {
      const e = await caught(() => env.seal('x', context as never));
      expect(e).toBeInstanceOf(TypeError);
      await expectOpenFails(env, sealed, context as never);
    }
    const edge = '~'.repeat(256);
    expect((await env.open(await env.seal('x', edge), edge)).toString()).toBe('x');
    expect((await env.open(await env.seal('x', ' '), ' ')).toString()).toBe('x');
  });

  it('wrong context fails', async () => {
    const sealed = await env.seal('row secret', 'users:1');
    await expectOpenFails(env, sealed, 'users:2');
    await expectOpenFails(env, sealed, 'users:1 ');
  });

  it('fails generically on a flipped byte in each binary field', async () => {
    const sealed = await env.seal('payload', CONTEXT);
    for (const i of [3, 4, 5]) {
      const f = fields(sealed);
      for (const index of [0, Buffer.from(f[i] as string, 'base64url').length - 1]) {
        const g = [...f];
        g[i] = flipByte(f[i] as string, index);
        await expectOpenFails(env, join(g));
      }
    }
  });

  it('fails generically when each of the six fields is swapped', async () => {
    const otherMode: Mode = mode === 'aes-kw' ? 'xwing' : 'aes-kw';
    const ring = createEnvelope({
      keks: [kek(mode, 'k1', true), kek(mode, 'k2'), kek(otherMode, 'k3')],
    });
    const a = fields(await ring.seal('payload a', CONTEXT));
    const b = fields(await ring.seal('payload b', CONTEXT));
    await expect(ring.open(join(a), CONTEXT)).resolves.toBeInstanceOf(Buffer);
    const swaps: [number, string][] = [
      [0, 'v2'],
      [1, otherMode],
      [2, 'k2'],
      [2, 'k3'],
      [2, 'nope'],
      [3, b[3] as string],
      [4, b[4] as string],
      [5, b[5] as string],
    ];
    for (const [i, value] of swaps) {
      const g = [...a];
      g[i] = value;
      await expectOpenFails(ring, join(g));
    }
  });

  it('fails generically on malformed values', async () => {
    const sealed = await env.seal('payload', CONTEXT);
    for (const bad of [
      '',
      'garbage',
      `${sealed}.`,
      `${sealed}=`,
      sealed.slice(0, -1),
      'x'.repeat(10 * 1024 * 1024),
      42,
      null,
    ]) {
      await expectOpenFails(env, bad as never);
    }
  });

  it('never reuses an iv or wrapped DEK across 1000 seals (sequential work, Promise.all)', async () => {
    const sealed = await Promise.all(Array.from({ length: 1000 }, () => env.seal('same', CONTEXT)));
    expect(new Set(sealed.map((s) => fields(s)[4])).size).toBe(1000);
    expect(new Set(sealed.map((s) => fields(s)[3])).size).toBe(1000);
  });
});

describe('keyring', () => {
  it('fails for a value whose kid is not in the ring', async () => {
    const a = createEnvelope({ keks: [kek('aes-kw', 'A', true)] });
    const b = createEnvelope({ keks: [kek('aes-kw', 'B', true)] });
    await expectOpenFails(b, await a.seal('x', CONTEXT));
  });

  it('fails for a value under the same kid but another key', async () => {
    const a = createEnvelope({ keks: [kek('aes-kw', 'A', true)] });
    const b = createEnvelope({ keks: [kek('aes-kw', 'A', true)] });
    await expectOpenFails(b, await a.seal('x', CONTEXT));
  });

  it('seals with a seal-only current KEK; only the secret ring opens', async () => {
    const pair = generateKek('xwing');
    const sealOnly = createEnvelope({
      keks: [{ id: 'x', mode: 'xwing', publicKey: pair.publicKey, current: true }],
    });
    const secret = createEnvelope({
      keks: [{ id: 'x', mode: 'xwing', secretKey: pair.secretKey, current: true }],
    });
    const sealed = await sealOnly.seal('db password', CONTEXT);
    await expectOpenFails(sealOnly, sealed);
    await expect(sealOnly.rewrap(sealed, CONTEXT)).rejects.toBeInstanceOf(EnvelopeError);
    expect((await secret.open(sealed, CONTEXT)).toString()).toBe('db password');
    const back = await secret.seal('back', CONTEXT);
    expect((await secret.open(back, CONTEXT)).toString()).toBe('back');
  });

  it('seal(Uint8Array) leaves the caller buffer intact', async () => {
    const env = createEnvelope({ keks: [kek('aes-kw', 'a', true)] });
    const input = randomBytes(48);
    const copy = Buffer.from(input);
    const sealed = await env.seal(input, CONTEXT);
    expect(input.equals(copy)).toBe(true);
    await env.rewrap(sealed, CONTEXT);
    expect(input.equals(copy)).toBe(true);
  });

  it('fails generically for a value under a non-current seal-only KEK in a mixed ring', async () => {
    const pair = generateKek('xwing');
    const writer = createEnvelope({
      keks: [{ id: 'p', mode: 'xwing', publicKey: pair.publicKey, current: true }],
    });
    const mixed = createEnvelope({
      keks: [kek('aes-kw', 'a', true), { id: 'p', mode: 'xwing', publicKey: pair.publicKey }],
    });
    const sealed = await writer.seal('x', CONTEXT);
    await expectOpenFails(mixed, sealed);
  });

  it('fails generically on a low-order X25519 ciphertext part', async () => {
    const env = createEnvelope({ keks: [kek('xwing', 'x', true)] });
    const f = fields(await env.seal('x', CONTEXT));
    const wrapped = Buffer.from(f[3] as string, 'base64url');
    wrapped.fill(0, 1088, 1120); // ct_X = 0: low-order point
    f[3] = wrapped.toString('base64url');
    await expectOpenFails(env, join(f));
  });
});

describe('rotation', () => {
  it.each([
    ['aes-kw', 'xwing'],
    ['xwing', 'aes-kw'],
    ['aes-kw', 'aes-kw'],
    ['xwing', 'xwing'],
  ] as const)('%s -> %s: old values open, needsRewrap and rewrap', async (from, to) => {
    const oldKek = kek(from, 'old', true);
    const before = createEnvelope({ keks: [oldKek] });
    const oldValue = await before.seal('rotate me', CONTEXT);

    const demoted = { ...oldKek, current: undefined } as unknown as Record<string, unknown>;
    delete demoted.current;
    const after = createEnvelope({ keks: [demoted as KekInput, kek(to, 'new', true)] });
    expect((await after.open(oldValue, CONTEXT)).toString()).toBe('rotate me');
    expect(after.needsRewrap(oldValue)).toBe(true);

    const rewrapped = await after.rewrap(oldValue, CONTEXT);
    expect(rewrapped.startsWith(`v1.${to}.new.`)).toBe(true);
    expect(after.needsRewrap(rewrapped)).toBe(false);
    expect((await after.open(rewrapped, CONTEXT)).toString()).toBe('rotate me');

    const again = await after.rewrap(rewrapped, CONTEXT);
    expect(again).not.toBe(rewrapped);
    expect(fields(again)[3]).not.toBe(fields(rewrapped)[3]);
    expect((await after.open(again, CONTEXT)).toString()).toBe('rotate me');
  });

  it('rewrap fails generically on a wrong context or a bad value', async () => {
    const env = createEnvelope({ keks: [kek('aes-kw', 'a', true)] });
    const sealed = await env.seal('x', CONTEXT);
    await expect(env.rewrap(sealed, 'other')).rejects.toBeInstanceOf(EnvelopeError);
    await expect(env.rewrap('garbage', CONTEXT)).rejects.toBeInstanceOf(EnvelopeError);
  });

  it('needsRewrap is false for a kid not in the ring, true for a known non-current kid', async () => {
    const stranger = createEnvelope({ keks: [kek('aes-kw', 'z', true)] });
    const oldKek = kek('aes-kw', 'old');
    const before = createEnvelope({ keks: [{ ...oldKek, current: true } as KekInput] });
    const env = createEnvelope({ keks: [oldKek, kek('aes-kw', 'new', true)] });
    expect(env.needsRewrap(await stranger.seal('x', CONTEXT))).toBe(false);
    expect(env.needsRewrap(await before.seal('x', CONTEXT))).toBe(true);
  });

  it('needsRewrap is false for a known kid this ring cannot open (seal-only or mode mismatch)', async () => {
    const pair = generateKek('xwing');
    const writer = createEnvelope({
      keks: [{ id: 'p', mode: 'xwing', publicKey: pair.publicKey, current: true }],
    });
    const xwingOld = createEnvelope({ keks: [kek('xwing', 'old', true)] });
    const env = createEnvelope({
      keks: [
        kek('aes-kw', 'new', true),
        { id: 'p', mode: 'xwing', publicKey: pair.publicKey },
        kek('aes-kw', 'old'),
      ],
    });
    expect(env.needsRewrap(await writer.seal('x', CONTEXT))).toBe(false); // seal-only kid
    // Nor does a polluted prototype make a seal-only KEK look like one that opens.
    const sealed = await writer.seal('x', CONTEXT);
    const proto = Object.prototype as Record<string, unknown>;
    proto.decap = 'x';
    try {
      expect(env.needsRewrap(sealed)).toBe(false);
    } finally {
      delete proto.decap;
    }
    expect(env.needsRewrap(await xwingOld.seal('x', CONTEXT))).toBe(false); // xwing value, aes-kw entry
    const secretRing = createEnvelope({
      keks: [kek('aes-kw', 'new', true), { id: 'p', mode: 'xwing', secretKey: pair.secretKey }],
    });
    expect(secretRing.needsRewrap(await writer.seal('x', CONTEXT))).toBe(true);
  });

  it('needsRewrap is false for garbage and never throws', () => {
    const env = createEnvelope({ keks: [kek('aes-kw', 'a', true)] });
    for (const bad of ['garbage', '', 'v1.aes-kw.a', 'x'.repeat(10 * 1024 * 1024), 42, null, undefined]) {
      expect(env.needsRewrap(bad as never)).toBe(false);
    }
  });
});

describe('error hygiene', () => {
  it('seal errors never contain the plaintext, context or key strings', async () => {
    const key = generateKek('aes-kw').key;
    const env = createEnvelope({ keks: [{ id: 'a', mode: 'aes-kw', key, current: true }] });
    const plaintext = `TOP-SECRET-${'p'.repeat(20)}`;
    const cases: [unknown, unknown][] = [
      [plaintext, 'bad\ncontext-SECRETCTX'],
      [`${plaintext}\uD800`, CONTEXT],
      [plaintext.repeat(5000), 'SECRETCTX'],
    ];
    for (const [pt, ctx] of cases) {
      const e = await caught(() => env.seal(pt as never, ctx as never));
      const text = `${e.message} ${String(e.stack)}`;
      expect(text).not.toContain('TOP-SECRET');
      expect(text).not.toContain('SECRETCTX');
      expect(text).not.toContain(key);
    }
  });

  it('open errors never contain the value or context', async () => {
    const env = createEnvelope({ keks: [kek('aes-kw', 'a', true)] });
    const sealed = await env.seal('x', CONTEXT);
    const e = await caught(() => env.open(sealed, 'SECRETCTX'));
    expect(e.message).toBe(OPEN_FAILED);
    expect(String(e.stack)).not.toContain('SECRETCTX');
    expect(String(e.stack)).not.toContain(fields(sealed)[3]);
  });
});

describe('EnvelopeOptions types', () => {
  it('accepts a readonly (as const) keyring (checked by tsc)', async () => {
    const keks = [
      { id: 'old', mode: 'aes-kw', key: generateKek('aes-kw').key },
      { id: 'new', mode: 'xwing', secretKey: generateKek('xwing').secretKey, current: true },
    ] as const;
    const env = createEnvelope({ keks });
    expect(Buffer.from(await env.open(await env.seal('hi', CONTEXT), CONTEXT)).toString()).toBe('hi');
  });
});
