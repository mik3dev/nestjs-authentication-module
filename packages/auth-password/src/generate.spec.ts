import { describe, expect, it } from 'vitest';
import { EFF_LARGE_WORDLIST } from './eff-wordlist';
import { generatePassphrase, generatePassword } from './generate';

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

  it('rejects alphabets with fewer than 2 unique code points', () => {
    expect(() => generatePassword({ alphabet: 'a' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: 'aaaa' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: '' })).toThrow(PASSWORD_ERROR);
    expect(() => generatePassword({ alphabet: 5 as unknown as string })).toThrow(PASSWORD_ERROR);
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
