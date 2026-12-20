import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { aadFor, MAX_SEALED_LENGTH, parse, serialize, type SealedParts } from './format';

const parts = (mode: 'aes-kw' | 'xwing', over: Partial<SealedParts> = {}): SealedParts => ({
  mode,
  kid: 'k1',
  wrapped: randomBytes(mode === 'aes-kw' ? 40 : 1160),
  iv: randomBytes(12),
  ct: randomBytes(17),
  ...over,
});
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const fields = (p: SealedParts): string[] => serialize(p).split('.');
const join = (f: string[]): string => f.join('.');

describe('v1 format', () => {
  it.each(['aes-kw', 'xwing'] as const)('round trips %s', mode => {
    const p = parts(mode, { ct: randomBytes(100) });
    const s = serialize(p);
    expect(s.startsWith(`v1.${mode}.k1.`)).toBe(true);
    expect(parse(s)).toEqual(p);
  });

  it('MAX_SEALED_LENGTH is the xwing max (64 KiB plaintext, 32-char kid)', () => {
    const p = parts('xwing', { kid: 'a'.repeat(32), ct: randomBytes(65536 + 16) });
    expect(serialize(p).length).toBe(MAX_SEALED_LENGTH);
    expect(parse(serialize(p))).toBeDefined();
  });

  it('accepts the minimum ct (1 B plaintext + tag) and rejects shorter / longer', () => {
    expect(parse(serialize(parts('aes-kw', { ct: randomBytes(17) })))).toBeDefined();
    expect(parse(serialize(parts('aes-kw', { ct: randomBytes(16) })))).toBeUndefined();
    expect(parse(serialize(parts('aes-kw', { ct: randomBytes(65553) })))).toBeUndefined();
  });

  it('parse returns undefined for non-string input', () => {
    for (const v of [undefined, null, 1, {}, [], Buffer.from('v1'), Symbol('x')]) {
      expect(parse(v)).toBeUndefined();
    }
  });

  it('rejects an over-long string before any split or decode', () => {
    const huge = 'v1.' + 'a.'.repeat(5 * 1024 * 1024);
    expect(huge.length).toBeGreaterThan(MAX_SEALED_LENGTH);
    expect(parse(huge)).toBeUndefined();
    expect(parse('a'.repeat(MAX_SEALED_LENGTH + 1))).toBeUndefined();
  });

  it('rejects wrong version, field count, mode and kid', () => {
    const f = fields(parts('aes-kw'));
    expect(parse(join(['v2', ...f.slice(1)]))).toBeUndefined();
    expect(parse(join(['V1', ...f.slice(1)]))).toBeUndefined();
    expect(parse(join(f.slice(0, 5)))).toBeUndefined();
    expect(parse(join([...f, 'AA']))).toBeUndefined();
    expect(parse(join([f[0]!, 'rsa', ...f.slice(2)]))).toBeUndefined();
    for (const kid of ['', 'a b', 'a'.repeat(33), 'é', 'a=']) {
      expect(parse(join([f[0]!, f[1]!, kid, ...f.slice(3)]))).toBeUndefined();
    }
  });

  it('rejects non-canonical base64url in every field', () => {
    const base = fields(parts('aes-kw', { ct: randomBytes(17) }));
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    // Always invalid: padding, other alphabets, whitespace.
    const always: ((v: string) => string)[] = [
      v => v + '=',
      v => v.slice(0, -1) + '+',
      v => v.slice(0, -1) + '/',
      v => ' ' + v.slice(1),
    ];
    // Length changes: invalid for the fixed-size fields (wrapped, iv); a variable-size ct may stay valid.
    const resized: ((v: string) => string)[] = [
      v => v + 'A',
      v => v.slice(0, -1),
      v => v.slice(0, -2),
    ];
    for (const idx of [3, 4, 5]) {
      for (const m of idx === 5 ? always : [...always, ...resized]) {
        const f = [...base];
        f[idx] = m(f[idx]!);
        expect(parse(join(f)), `field ${idx}`).toBeUndefined();
      }
    }
    // Trailing bits set: 17 B ct = 23 chars, 2 spare bits.
    const f = fields(parts('aes-kw', { ct: randomBytes(17) }));
    const last = f[5]!;
    const flipped = last.slice(0, -1) + alphabet[alphabet.indexOf(last.at(-1)!) ^ 1];
    expect(parse(join([...f.slice(0, 5), flipped]))).toBeUndefined();
  });

  it('rejects wrong wrapped length per mode and iv != 12', () => {
    expect(parse(serialize(parts('aes-kw', { wrapped: randomBytes(1160) })))).toBeUndefined();
    expect(parse(serialize(parts('xwing', { wrapped: randomBytes(40) })))).toBeUndefined();
    expect(parse(serialize(parts('aes-kw', { wrapped: randomBytes(39) })))).toBeUndefined();
    expect(parse(serialize(parts('aes-kw', { iv: randomBytes(11) })))).toBeUndefined();
    expect(parse(serialize(parts('aes-kw', { iv: randomBytes(13) })))).toBeUndefined();
  });

  it('parse never throws on garbage', () => {
    for (const s of ['', '.', '....', 'v1.....', 'v1.aes-kw.k..', '\u0000', 'v1.aes-kw.k.%.%.%']) {
      expect(parse(s)).toBeUndefined();
    }
  });
});

describe('aadFor', () => {
  it.each(['aes-kw', 'xwing'] as const)('is first four fields || 0x00 || context (%s)', mode => {
    const p = parts(mode);
    const four = fields(p).slice(0, 4).join('.');
    expect(four).toBe(`v1.${mode}.k1.${b64(p.wrapped)}`);
    const expected = Buffer.concat([
      Buffer.from(four, 'utf8'),
      Buffer.from([0]),
      Buffer.from('users.email', 'utf8'),
    ]);
    expect(aadFor(p, 'users.email').equals(expected)).toBe(true);
  });

  it('differs per kid, wrapped and context', () => {
    const p = parts('aes-kw');
    const base = aadFor(p, 'c');
    expect(aadFor({ ...p, kid: 'k2' }, 'c').equals(base)).toBe(false);
    expect(aadFor({ ...p, wrapped: randomBytes(40) }, 'c').equals(base)).toBe(false);
    expect(aadFor(p, 'd').equals(base)).toBe(false);
  });
});
