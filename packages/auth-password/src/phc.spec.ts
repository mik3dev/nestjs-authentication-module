import { describe, expect, it } from 'vitest';
import { formatPhc, parsePhc, type PhcHash } from './phc';

const LIMITS = { maxM: 262144, maxT: 16 };
const REF =
  '$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc';

const b64 = (n: number, fill = 7): string =>
  Buffer.alloc(n, fill).toString('base64').replace(/=+$/, '');
const SALT = b64(16);
const TAG = b64(32);
const build = (params: string, salt = SALT, tag = TAG, head = '$argon2id$v=19'): string =>
  `${head}$${params}$${salt}$${tag}`;

describe('parsePhc', () => {
  it('parses the reference string', () => {
    const h = parsePhc(REF, LIMITS);
    expect(h).toBeDefined();
    expect(h).toMatchObject({ m: 65536, t: 2, p: 1 });
    expect(h?.pv).toBeUndefined();
    expect(h?.salt.toString('utf8')).toBe('somesalt');
    expect(h?.tag).toHaveLength(32);
  });

  it('parses pv', () => {
    expect(parsePhc(build('m=19456,t=2,p=1,pv=k1_A-z'), LIMITS)?.pv).toBe('k1_A-z');
  });

  it('accepts boundary values', () => {
    expect(parsePhc(build('m=8,t=1,p=1', b64(8), b64(16)), LIMITS)).toBeDefined();
    expect(parsePhc(build('m=128,t=16,p=16', b64(64), b64(64)), LIMITS)).toBeDefined();
    expect(parsePhc(build('m=262144,t=2,p=1'), LIMITS)).toBeDefined();
    expect(parsePhc(build(`m=19456,t=2,p=1,pv=${'a'.repeat(32)}`), LIMITS)).toBeDefined();
  });

  it.each<[string, unknown]>([
    ['number', 42],
    ['undefined', undefined],
    ['null', null],
    ['object', {}],
    ['buffer', Buffer.from(REF)],
    ['empty', ''],
    ['argon2i', build('m=65536,t=2,p=1', SALT, TAG, '$argon2i$v=19')],
    ['argon2d', build('m=65536,t=2,p=1', SALT, TAG, '$argon2d$v=19')],
    ['v=16', build('m=65536,t=2,p=1', SALT, TAG, '$argon2id$v=16')],
    ['missing v', `$argon2id$m=65536,t=2,p=1$${SALT}$${TAG}`],
    ['reordered', build('t=2,m=65536,p=1')],
    ['duplicate key', build('m=65536,m=65536,t=2,p=1')],
    ['unknown key data', build('m=65536,t=2,p=1,data=abc')],
    ['unknown key keyid', build('m=65536,t=2,p=1,keyid=abc')],
    ['pv empty', build('m=65536,t=2,p=1,pv=')],
    ['pv bad char', build('m=65536,t=2,p=1,pv=a.b')],
    ['pv too long', build(`m=65536,t=2,p=1,pv=${'a'.repeat(33)}`)],
    ['leading zeros', build('m=019456,t=2,p=1')],
    ['plus sign', build('m=65536,t=+2,p=1')],
    ['minus sign', build('m=65536,t=-2,p=1')],
    ['decimal', build('m=65536,t=2,p=1.0')],
    ['11 digits', build('m=12345678901,t=2,p=1')],
    ['t=0', build('m=65536,t=0,p=1')],
    ['p=0', build('m=65536,t=2,p=0')],
    ['p=17', build('m=65536,t=2,p=17')],
    ['m < 8p', build('m=15,t=2,p=2')],
    ['m > maxM', build('m=262145,t=2,p=1')],
    ['t > maxT', build('m=65536,t=17,p=1')],
    ['salt 7 bytes', build('m=65536,t=2,p=1', b64(7))],
    ['salt 65 bytes', build('m=65536,t=2,p=1', b64(65))],
    ['tag 15 bytes', build('m=65536,t=2,p=1', SALT, b64(15))],
    ['tag 65 bytes', build('m=65536,t=2,p=1', SALT, b64(65))],
    ['padded salt', build('m=65536,t=2,p=1', `${SALT}==`)],
    ['padded tag', build('m=65536,t=2,p=1', SALT, Buffer.alloc(32, 7).toString('base64'))],
    ['invalid b64 chars', build('m=65536,t=2,p=1', `${SALT.slice(0, -1)}*`)],
    ['non-canonical bits', build('m=65536,t=2,p=1', 'AAAAAAAAAAAAAAAAAAAAAB')],
    ['extra segment', `${REF}$extra`],
    ['trailing whitespace', `${REF} `],
    ['leading whitespace', ` ${REF}`],
    ['trailing newline', `${REF}\n`],
    ['too long', `$argon2id$v=19$m=65536,t=2,p=1$${'A'.repeat(600)}$${TAG}`],
    ['huge', 'a'.repeat(10_000_000)],
  ])('rejects %s', (_name, input) => {
    expect(parsePhc(input, LIMITS)).toBeUndefined();
  });

  it('never throws on odd inputs', () => {
    const hostile = {
      toString: () => {
        throw new Error('boom');
      },
    };
    for (const v of [hostile, Symbol('x'), 1n, () => REF, [REF]]) {
      expect(parsePhc(v, LIMITS)).toBeUndefined();
    }
  });
});

describe('formatPhc', () => {
  const strip = (b: Buffer): string => b.toString('base64').replace(/=+$/, '');

  it('round trips without pv', () => {
    const h: PhcHash = {
      m: 19456,
      t: 2,
      p: 1,
      salt: Buffer.alloc(16, 1),
      tag: Buffer.alloc(32, 2),
    };
    const s = formatPhc(h);
    expect(s).toBe(
      `$argon2id$v=19$m=19456,t=2,p=1$${strip(h.salt)}$${strip(h.tag)}`,
    );
    expect(parsePhc(s, LIMITS)).toEqual(h);
  });

  it('round trips with pv', () => {
    const h: PhcHash = {
      m: 19456,
      t: 3,
      p: 2,
      pv: 'k1',
      salt: Buffer.alloc(16, 9),
      tag: Buffer.alloc(32, 4),
    };
    const s = formatPhc(h);
    expect(s).toContain('m=19456,t=3,p=2,pv=k1$');
    expect(parsePhc(s, LIMITS)).toEqual(h);
  });

  it('reproduces the reference string', () => {
    const h = parsePhc(REF, LIMITS) as PhcHash;
    expect(formatPhc(h)).toBe(REF);
  });
});
