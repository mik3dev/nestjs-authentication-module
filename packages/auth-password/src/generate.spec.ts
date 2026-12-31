import { describe, expect, it } from 'vitest';
import { EFF_LARGE_WORDLIST } from './eff-wordlist';
import { generatePassphrase, generatePassword } from './generate';
import { checkPassword, DEFAULT_PASSWORD_POLICY } from './policy';

const DEFAULT_ALPHABET = /^[A-Za-z0-9]+$/;
const PASSWORD_ERROR = 'invalid password generator options';

describe('EFF wordlist', () => {
  it('has 7776 unique lowercase entries', () => {
    expect(EFF_LARGE_WORDLIST).toHaveLength(7776);
    expect(new Set(EFF_LARGE_WORDLIST).size).toBe(7776);
    for (const w of EFF_LARGE_WORDLIST) expect(w).toMatch(/^[a-z-]+$/);
  });

  it('is frozen', () => {
    expect(Object.isFrozen(EFF_LARGE_WORDLIST)).toBe(true);
  });
});

describe('generatePassword', () => {
  it('defaults to 20 chars from A-Za-z0-9', () => {
    const p = generatePassword();
    expect(p).toHaveLength(20);
    expect(p).toMatch(DEFAULT_ALPHABET);
  });

  it('honours length bounds 8..1024', () => {
    expect(generatePassword({ length: 8 })).toHaveLength(8);
    expect(generatePassword({ length: 1024 })).toHaveLength(1024);
  });

  it.each([7, 1025, 8.5, NaN, Infinity, '20', null])('rejects length %s', length => {
    expect(() => generatePassword({ length: length as number })).toThrow(PASSWORD_ERROR);
  });

  it('dedupes the alphabet', () => {
    const p = generatePassword({ length: 200, alphabet: 'aab' });
    expect(p).toMatch(/^[ab]+$/);
    expect(p).toContain('a');
    expect(p).toContain('b');
  });

  it('rejects non-well-formed, non-NFKC-stable and NFKC-colliding alphabets', () => {
    expect(() => generatePassword({ alphabet: 'aａ' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: '\uD800ab' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: 'ﬁab' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: 'ａb' })).toThrow(PASSWORD_ERROR);
    expect(generatePassword({ alphabet: 'éa', length: 50 })).toMatch(/^[éa]+$/);
  });

  it.each([
    ['a letter and a combining mark', 'e\u0301'],
    ['a sign and its negation overlay', '<\u0338'],
    ['Hangul jamo', '\u1100\u1161'],
    ['a Hangul syllable and a final jamo', '\uAC00\u11A8'],
    ['marks that NFKC reorders', 'x\u0301\u0327'],
  ])('rejects symbols that change next to each other under NFKC: %s', (_, alphabet) => {
    expect(() => generatePassword({ alphabet })).toThrow(PASSWORD_ERROR);
  });

  it('rejects alphabets with fewer than 2 unique code points', () => {
    expect(() => generatePassword({ alphabet: 'a' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: 'aaaa' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: '' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: 5 as unknown as string })).toThrow(PASSWORD_ERROR);
  });

  it('accepts at most 1024 unique symbols; duplicates do not count', () => {
    const cjk = (n: number): string =>
      Array.from({ length: n }, (_, i) => String.fromCodePoint(0x4e00 + i)).join('');
    expect(() => generatePassword({ alphabet: cjk(1025) })).toThrow(PASSWORD_ERROR);
    expect(Array.from(generatePassword({ alphabet: cjk(1024) + cjk(1024) }))).toHaveLength(20);
  });

  it('samples by code point, not UTF-16 unit', () => {
    const alphabet = 'é🔒x';
    const allowed = new Set(Array.from(alphabet));
    const p = generatePassword({ length: 300, alphabet });
    const points = Array.from(p);
    expect(points).toHaveLength(300);
    for (const c of points) expect(allowed.has(c)).toBe(true);
    expect(new Set(points).size).toBe(3);
  });

  it('rejects unknown option keys and non-object options without echoing values', () => {
    expect(() => generatePassword({ lenght: 12 } as never)).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ [Symbol('x')]: 1 } as never)).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword('secret-value' as never)).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword(null as never)).toThrow(PASSWORD_ERROR);
    try {
      generatePassword({ length: 'secret-value' as never });
    } catch (e) {
      expect((e as Error).message).not.toContain('secret-value');
    }
  });

  it('accepts explicit undefined option values', () => {
    expect(generatePassword({ length: undefined, alphabet: undefined })).toHaveLength(20);
  });

  // Per-symbol frequency bound: 62 000 samples over 62 symbols, expected 1000 each.
  // Each count ~ Binomial(62000, 1/62): sd ~ 31.4, so +-25 % (250) is ~8 sd; flake
  // probability is negligible, while a modulo-biased or skewed source would still fail.
  it('is uniform over the default alphabet within +-25 %', () => {
    const counts = new Map<string, number>();
    for (let i = 0; i < 62; i++) {
      for (const c of generatePassword({ length: 1000 })) counts.set(c, (counts.get(c) ?? 0) + 1);
    }
    expect(counts.size).toBe(62);
    for (const n of counts.values()) {
      expect(n).toBeGreaterThanOrEqual(750);
      expect(n).toBeLessThanOrEqual(1250);
    }
  });
});

describe('generator options', () => {
  it.each([[[]], [new Array(12)]])('rejects an array as options', arr => {
    expect(() => generatePassword(arr as never)).toThrow(PASSWORD_ERROR);
    expect(() => generatePassphrase(arr as never)).toThrow(PASSWORD_ERROR);
  });
});

describe('generatePassphrase', () => {
  const words = new Set(EFF_LARGE_WORDLIST);

  it('defaults to 6 words joined by "-"', () => {
    // Entries may contain "-" (drop-down), so split() is ambiguous: match the list instead.
    const alt = EFF_LARGE_WORDLIST.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
    const re = new RegExp(`^(?:(?:${alt})-){5}(?:${alt})$`);
    for (let i = 0; i < 50; i++) expect(generatePassphrase()).toMatch(re);
  });

  it('default words option yields exactly 6 list words (space separator)', () => {
    for (let i = 0; i < 200; i++) {
      const parts = generatePassphrase({ separator: ' ' }).split(' ');
      expect(parts).toHaveLength(6);
      for (const w of parts) expect(words.has(w)).toBe(true);
    }
  });

  it('draws every word from the list (custom separator)', () => {
    const p = generatePassphrase({ words: 10, separator: ' ' });
    const parts = p.split(' ');
    expect(parts).toHaveLength(10);
    for (const w of parts) expect(words.has(w)).toBe(true);
  });

  it('supports an empty separator and multi-code-point separators', () => {
    expect(generatePassphrase({ words: 4, separator: '' })).toMatch(/^[a-z-]+$/);
    const p = generatePassphrase({ words: 4, separator: '🔒🔒' });
    expect(p.split('🔒🔒')).toHaveLength(4);
  });

  it.each([3, 65, 4.5, NaN, '6', null])('rejects words %s', n => {
    expect(() => generatePassphrase({ words: n as number })).toThrow(PASSWORD_ERROR);
  });

  it('accepts the bounds 4 and 64', () => {
    expect(generatePassphrase({ words: 4, separator: ' ' }).split(' ')).toHaveLength(4);
    expect(generatePassphrase({ words: 64, separator: ' ' }).split(' ')).toHaveLength(64);
  });

  it('rejects bad separators and unknown keys', () => {
    expect(() => generatePassphrase({ separator: 1 as never })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassphrase({ separator: '123456789' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassphrase({ separator: '\uD800' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassphrase({ separator: '12345678' })).not.toThrow();
    expect(() => generatePassphrase({ word: 6 } as never)).toThrow(PASSWORD_ERROR);
    expect(() => generatePassphrase(7 as never)).toThrow(PASSWORD_ERROR);
  });

  it('produces different passphrases', () => {
    expect(generatePassphrase()).not.toBe(generatePassphrase());
  });
});

describe('generator options are own properties only', () => {
  it('ignores Object.prototype.alphabet / words / separator pollution', () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.alphabet = '!@';
    proto.words = 1; // invalid if it were read
    proto.separator = '+';
    try {
      expect(generatePassword({})).toMatch(DEFAULT_ALPHABET);
      const phrase = generatePassphrase({});
      expect(phrase.split('-')).toHaveLength(6);
      expect(phrase).not.toContain('+');
    } finally {
      delete proto.alphabet;
      delete proto.words;
      delete proto.separator;
    }
  });

  it('ignores the same pollution when called without options', () => {
    const proto = Object.prototype as Record<string, unknown>;
    const polluted = { length: 8, alphabet: '01', words: 4, separator: '+' };
    let password: string;
    let phrase: string;
    try {
      Object.assign(proto, polluted);
      password = generatePassword();
      phrase = generatePassphrase();
    } finally {
      for (const key of Object.keys(polluted)) delete proto[key];
    }
    expect(password).toHaveLength(20);
    expect(password).not.toMatch(/^[01]+$/);
    expect(phrase).not.toContain('+');
    expect(phrase.split('-').length).toBeGreaterThanOrEqual(6);
  });

  it('an alphabet that NFKC would merge is refused under Array species pollution', () => {
    const ctor = Object.getOwnPropertyDescriptor(Array.prototype, 'constructor');
    // `.map` would build this instead of an array: every pair of neighbours would look unchanged.
    class FakeSpecies {
      join(): string {
        return '';
      }
    }
    let error: unknown;
    try {
      Object.defineProperty(Array.prototype, 'constructor', {
        value: { [Symbol.species]: FakeSpecies },
        configurable: true,
        writable: true,
      });
      generatePassword({ alphabet: 'e\u0301xyz' });
    } catch (e) {
      error = e;
    } finally {
      Object.defineProperty(Array.prototype, 'constructor', ctor as PropertyDescriptor);
    }
    expect((error as Error | undefined)?.message).toBe(PASSWORD_ERROR);
  });

  it('maps a throwing getter or ownKeys trap to the constant message', () => {
    const getter = {
      get alphabet(): string {
        throw new Error('getter detail');
      },
    };
    expect(() => generatePassword(getter)).toThrow(new Error(PASSWORD_ERROR));
    const trap = new Proxy({}, { ownKeys: () => { throw new Error('trap detail'); } });
    expect(() => generatePassphrase(trap)).toThrow(new Error(PASSWORD_ERROR));
  });
});

describe('generator options from a revoked Proxy', () => {
  it('maps a revoked Proxy as the options to the constant message', () => {
    const revoked = (): object => {
      const { proxy, revoke } = Proxy.revocable({}, {});
      revoke();
      return proxy;
    };
    const error = new Error('invalid password generator options');
    expect(() => generatePassword(revoked() as never)).toThrow(error);
    expect(() => generatePassphrase(revoked() as never)).toThrow(error);
  });
});

describe('generator properties over random options', () => {
  const RUNS = 300;
  const ASCII = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i));
  const SAFE = [...ASCII, ...Array.from('éüñßøΩЖ漢字한🔒🎲')];
  // Combining marks, Hangul jamo and compatibility characters: some mixes are invalid.
  const RISKY = [...Array.from('aex<é가한ﬁａ①'), ...Array.from('\u0301\u0327\u0338\u1100\u1161\u11A8')];

  /** Seeded (mulberry32), so every run draws the same options; the output itself stays random. */
  function seeded(seed: number): (min: number, max: number) => number {
    let state = seed;
    return (min, max) => {
      state = (state + 0x6d2b79f5) | 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return min + (((t ^ (t >>> 14)) >>> 0) % (max - min + 1));
    };
  }

  async function expectGoodPassword(length: number, alphabet: string): Promise<void> {
    const p = generatePassword({ length, alphabet });
    const context = JSON.stringify({ length, alphabet, p });
    const points = Array.from(p);
    expect(points.length, context).toBe(length);
    expect(points.every((c) => alphabet.includes(c)), context).toBe(true);
    expect(p.normalize('NFKC') === p, context).toBe(true);
    if (length <= 64) expect(await checkPassword(p, { minLength: 8 }), context).toEqual({ ok: true, problems: [] });
  }

  it('generatePassword: exact length, only alphabet symbols, NFKC-stable, passes the policy', async () => {
    const int = seeded(33);
    for (let i = 0; i < RUNS; i++) {
      const size = int(2, 40);
      const symbols = new Set([SAFE[0], SAFE[1]]); // at least two unique ones
      for (let j = 0; j < size; j++) symbols.add(SAFE[int(0, SAFE.length - 1)]);
      await expectGoodPassword(i % 2 ? int(8, 64) : int(8, 1024), [...symbols].join(''));
    }
  });

  it('the defaults of both generators pass the default policy', async () => {
    for (let i = 0; i < RUNS; i++) {
      for (const p of [generatePassword(), generatePassphrase()]) {
        expect(await checkPassword(p), p).toEqual({ ok: true, problems: [] });
      }
    }
  });

  it('generatePassword: a risky alphabet is refused or gives the same guarantees', async () => {
    const int = seeded(34);
    let refused = 0;
    for (let i = 0; i < RUNS; i++) {
      const alphabet = Array.from({ length: int(2, 4) }, () => RISKY[int(0, RISKY.length - 1)]).join('');
      try {
        generatePassword({ alphabet });
      } catch (e) {
        expect(e).toEqual(new Error(PASSWORD_ERROR));
        refused++;
        continue;
      }
      await expectGoodPassword(int(8, 64), alphabet);
    }
    expect(refused).toBeGreaterThan(0);
    expect(refused).toBeLessThan(RUNS);
  });

  it('generatePassphrase: exact word count from the list, joined by the separator, usable', async () => {
    const int = seeded(35);
    const words = new Set(EFF_LARGE_WORDLIST);
    // Not a-z or "-": those appear inside words, so split() would be ambiguous.
    const pool = [...SAFE, '\u0301', '\u1161'].filter((c) => !/[a-z-]/.test(c));
    for (let i = 0; i < RUNS; i++) {
      const count = i % 2 ? int(4, 6) : int(4, 64);
      const separator = Array.from({ length: int(1, 8) }, () => pool[int(0, pool.length - 1)]).join('');
      const p = generatePassphrase({ words: count, separator });
      const context = JSON.stringify({ count, separator, p });
      const parts = p.split(separator);
      expect(parts.length, context).toBe(count);
      expect(parts.every((w) => words.has(w)), context).toBe(true);
      if (Array.from(p.normalize('NFKC')).length <= 64) {
        expect(await checkPassword(p, { minLength: 8 }), context).toEqual({ ok: true, problems: [] });
      }
    }
  });
});

// The README and the TSDoc of `words` say this: 6 words always pass, 7 or more may be too long.
it('6 words and a one-character separator always fit the default policy; 7 may not', () => {
  const lengths = EFF_LARGE_WORDLIST.map(w => w.length);
  const longest = (words: number) => words * Math.max(...lengths) + (words - 1);
  const { minLength, maxLength } = DEFAULT_PASSWORD_POLICY;
  expect(longest(6)).toBeLessThanOrEqual(maxLength);
  expect(6 * Math.min(...lengths) + 5).toBeGreaterThanOrEqual(minLength);
  expect(longest(7)).toBeGreaterThan(maxLength);
});
