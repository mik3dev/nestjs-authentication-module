import { describe, expect, it, vi } from 'vitest';
import { checkPassword, DEFAULT_PASSWORD_POLICY } from './policy';

const OPTIONS_ERROR = 'invalid password policy options';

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

describe('checkPassword malformed strings', () => {
  it('treats a lone surrogate like non-string input', async () => {
    const nonString = await checkPassword(42 as never);
    expect(await checkPassword('\uD800' + 'a'.repeat(20))).toEqual(nonString);
    expect(await checkPassword('a'.repeat(20) + '\uDC00')).toEqual(nonString);
  });
});

describe('checkPassword length', () => {
  it('rejects 14 code points and accepts 15 by default', async () => {
    expect(await checkPassword('a'.repeat(14))).toEqual({ ok: false, problems: ['too_short'] });
    expect(await checkPassword('a'.repeat(15))).toEqual({ ok: true, problems: [] });
  });

  it('honours minLength below the default (logins with a second factor)', async () => {
    expect((await checkPassword('a'.repeat(7), { minLength: 8 })).problems).toEqual(['too_short']);
    expect((await checkPassword('a'.repeat(8), { minLength: 8 })).ok).toBe(true);
  });

  it('rejects 65 and accepts 64 by default', async () => {
    expect((await checkPassword('a'.repeat(64))).ok).toBe(true);
    expect(await checkPassword('a'.repeat(65))).toEqual({ ok: false, problems: ['too_long'] });
  });

  it('honours maxLength', async () => {
    expect((await checkPassword('a'.repeat(100), { maxLength: 128 })).ok).toBe(true);
  });

  it('counts code points, not UTF-16 units', async () => {
    expect((await checkPassword('🔒'.repeat(15))).ok).toBe(true);
    expect((await checkPassword('🔒'.repeat(14))).problems).toEqual(['too_short']);
  });

  it('accepts spaces-only of sufficient length', async () => {
    expect((await checkPassword(' '.repeat(15))).ok).toBe(true);
  });

  it('applies NFKC before counting', async () => {
    // 'ﬁ' normalizes to 'fi' (2 code points): 8 of them = 16
    expect((await checkPassword('ﬁ'.repeat(8))).ok).toBe(true);
    expect((await checkPassword('ﬁ'.repeat(7))).problems).toEqual(['too_short']);
  });

  it('treats non-strings as too_short', async () => {
    for (const bad of [undefined, null, 123456789012345, {}, ['a'.repeat(15)]]) {
      expect(await checkPassword(bad as never)).toEqual({ ok: false, problems: ['too_short'] });
    }
  });

  it('treats over 1024 bytes as too_long even with a large maxLength', async () => {
    const r = await checkPassword('a'.repeat(1025), { maxLength: 1024 });
    expect(r).toEqual({ ok: false, problems: ['too_long'] });
    const multi = await checkPassword('€'.repeat(400), { maxLength: 1024 });
    expect(multi.problems).toEqual(['too_long']);
    expect((await checkPassword('a'.repeat(1024), { maxLength: 1024 })).ok).toBe(true);
  });

  it('does not throw on huge input', async () => {
    expect((await checkPassword('a'.repeat(1_000_000))).problems).toEqual(['too_long']);
  });
});

describe('checkPassword forbiddenWords', () => {
  it('matches case-insensitively as a substring', async () => {
    const r = await checkPassword('xxxxALICExxyyyy', { forbiddenWords: ['Alice'] });
    expect(r).toEqual({ ok: false, problems: ['contains_forbidden_word'] });
  });

  it('ignores words shorter than 4 code points', async () => {
    expect((await checkPassword('xxxxxxalxxxxyyyy', { forbiddenWords: ['al'] })).ok).toBe(true);
    expect((await checkPassword('xxxxxabcxxxxyyyy', { forbiddenWords: ['abc'] })).ok).toBe(true);
    expect((await checkPassword('xxxxabcdxxxxyyyy', { forbiddenWords: ['abcd'] })).ok).toBe(false);
  });

  it('counts code points for the minimum word length', async () => {
    expect((await checkPassword('xxxxxx🔒🔒🔒xxyyyy', { forbiddenWords: ['🔒🔒🔒'] })).ok).toBe(true);
    expect((await checkPassword('xxxxx🔒🔒🔒🔒xxyyyy', { forbiddenWords: ['🔒🔒🔒🔒'] })).ok).toBe(false);
  });

  it('normalizes words with NFKC', async () => {
    const r = await checkPassword('xxxxfinancexxxx', { forbiddenWords: ['ﬁnance'] });
    expect(r.problems).toEqual(['contains_forbidden_word']);
  });

  it('reports length and word problems together', async () => {
    const r = await checkPassword('alice', { forbiddenWords: ['alice'] });
    expect(r.problems).toEqual(['too_short', 'contains_forbidden_word']);
  });
});

describe('checkPassword options validation', () => {
  it.each([
    ['minLength 0', { minLength: 0 }],
    ['minLength float', { minLength: 8.5 }],
    ['minLength string', { minLength: '8' }],
    ['maxLength 63', { maxLength: 63 }],
    ['maxLength 1025', { maxLength: 1025 }],
    ['maxLength < minLength', { minLength: 100, maxLength: 80 }],
    ['unknown key', { minLenght: 8 }],
    ['symbol key', { [Symbol('x')]: 1 }],
    ['forbiddenWords not array', { forbiddenWords: 'alice' }],
    ['forbiddenWords non-string', { forbiddenWords: [1] }],
    ['forbiddenWords sparse', { forbiddenWords: new Array(2) }],
    ['breachChecker not object', { breachChecker: 5 }],
    ['breachChecker no isBreached', { breachChecker: {} }],
    ['options array', []],
    ['options null', null],
  ])('throws for %s', async (_n, options) => {
    await expect(checkPassword('a'.repeat(10), options as never)).rejects.toThrow(OPTIONS_ERROR);
  });

  it('does not echo option values', async () => {
    await expect(checkPassword('x', { forbiddenWords: [123456789] } as never)).rejects.toThrow(
      new Error(OPTIONS_ERROR),
    );
  });
});

describe('checkPassword breachChecker', () => {
  it('is not called when another problem exists', async () => {
    const isBreached = vi.fn().mockResolvedValue(true);
    await checkPassword('short', { breachChecker: { isBreached } });
    await checkPassword('alicealicealice', {
      forbiddenWords: ['alice'],
      breachChecker: { isBreached },
    });
    expect(isBreached).not.toHaveBeenCalled();
  });

  it('adds breached when the checker says so', async () => {
    const isBreached = vi.fn().mockResolvedValue(true);
    const r = await checkPassword('password12345678', { breachChecker: { isBreached } });
    expect(r).toEqual({ ok: false, problems: ['breached'] });
    expect(isBreached).toHaveBeenCalledTimes(1);
  });

  it('gives the checker the NFKC form, which is what gets hashed', async () => {
    const isBreached = vi.fn(async (value: string) => value === 'password-password');
    // U+FF50, a full-width p: another string, but the same password once hashed.
    const r = await checkPassword('\uff50assword-\uff50assword', { breachChecker: { isBreached } });
    expect(isBreached).toHaveBeenCalledWith('password-password');
    expect(r).toEqual({ ok: false, problems: ['breached'] });
  });

  it('is ok when not breached', async () => {
    const r = await checkPassword('password12345678', {
      breachChecker: { isBreached: async () => false },
    });
    expect(r.ok).toBe(true);
  });

  it.each([['undefined', undefined], ['null', null], ['0', 0], ['1', 1], ['a string', 'false']])(
    'fails when the checker answers %s instead of a boolean',
    async (_, answer) => {
      const isBreached = async () => answer as unknown as boolean;
      await expect(
        checkPassword('password12345678', { breachChecker: { isBreached } }),
      ).rejects.toThrow(/^breach check failed$/);
    },
  );

  it('propagates a rejecting checker', async () => {
    await expect(
      checkPassword('password12345678', {
        breachChecker: { isBreached: () => Promise.reject(new Error('breach check failed')) },
      }),
    ).rejects.toThrow('breach check failed');
  });
});

describe('checkPassword options are own properties only', () => {
  it('ignores Object.prototype.minLength / maxLength pollution', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.minLength = 50;
    proto.maxLength = 1; // invalid if it were read
    try {
      await expect(checkPassword('abcdefghijklmnop', {})).resolves.toEqual({ ok: true, problems: [] });
      await expect(checkPassword('abcdefghijklmnop')).resolves.toEqual({ ok: true, problems: [] });
    } finally {
      delete proto.minLength;
      delete proto.maxLength;
    }
  });

  it('maps a throwing getter or ownKeys trap to the constant message', async () => {
    const getter = {
      get minLength(): number {
        throw new Error('getter detail');
      },
    };
    await expect(checkPassword('abcdefghijklmnop', getter)).rejects.toThrow(new Error(OPTIONS_ERROR));
    const trap = new Proxy({}, { ownKeys: () => { throw new Error('trap detail'); } });
    await expect(checkPassword('abcdefghijklmnop', trap)).rejects.toThrow(new Error(OPTIONS_ERROR));
  });
});

describe('checkPassword forbiddenWords hardening', () => {
  it('maps a Proxy forbiddenWords whose index or length getter throws to the constant message', async () => {
    for (const bad of ['0', 'length']) {
      const forbiddenWords = new Proxy(['acme'], {
        get(target, key, receiver) {
          if (key === bad) throw new Error('trap detail');
          return Reflect.get(target, key, receiver);
        },
      });
      await expect(checkPassword('abcdefghijklmnop', { forbiddenWords })).rejects.toThrow(
        new Error(OPTIONS_ERROR),
      );
    }
  });
});

describe('checkPassword under Array species pollution', () => {
  it('still applies forbidden words', async () => {
    const runs = underSpeciesPollution(() =>
      checkPassword('xxxxALICExxyyyy', { forbiddenWords: ['Alice', 'abc'] }),
    );
    const settled = await Promise.allSettled(
      runs.map((r) => ('value' in r ? r.value : Promise.reject(r.error))),
    );
    for (const s of settled) {
      expect(s).toEqual({
        status: 'fulfilled',
        value: { ok: false, problems: ['contains_forbidden_word'] },
      });
    }
  });
});

describe('PasswordPolicyOptions types', () => {
  it('accepts readonly (as const) forbiddenWords (checked by tsc)', async () => {
    const forbiddenWords = ['Alice', 'example'] as const;
    expect(await checkPassword('xxxxALICExxyyyy', { forbiddenWords })).toEqual({
      ok: false,
      problems: ['contains_forbidden_word'],
    });
  });
});

describe('checkPassword options from a revoked Proxy', () => {
  const revoked = (): object => {
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    return proxy;
  };

  it.each([
    ['options', () => revoked()],
    ['forbiddenWords', () => ({ forbiddenWords: revoked() })],
    ['breachChecker', () => ({ breachChecker: revoked() })],
    [
      'breachChecker isBreached getter',
      () => ({
        breachChecker: {
          get isBreached(): never {
            throw new Error('getter detail');
          },
        },
      }),
    ],
  ])('maps a revoked Proxy / throwing getter at %s to the constant message', async (_n, make) => {
    await expect(checkPassword('a'.repeat(10), make() as never)).rejects.toThrow(
      new Error('invalid password policy options'),
    );
  });
});

describe('checkPassword calls the validated isBreached', () => {
  it('a getter returning another function on a later read cannot swap the checker', async () => {
    const validated = vi.fn().mockResolvedValue(true);
    const swapped = vi.fn().mockResolvedValue(false);
    let reads = 0;
    const breachChecker = {
      get isBreached() {
        reads += 1;
        return reads === 1 ? validated : swapped;
      },
    };
    const result = await checkPassword('a'.repeat(15), { breachChecker });
    expect(validated).toHaveBeenCalledWith('a'.repeat(15));
    expect(swapped).not.toHaveBeenCalled();
    expect(result).toEqual({ ok: false, problems: ['breached'] });
    expect(reads).toBe(1);
  });

  it('calls isBreached with the checker as this', async () => {
    const checker = {
      seen: undefined as unknown,
      async isBreached(this: { seen: unknown }): Promise<boolean> {
        this.seen = this;
        return false;
      },
    };
    await checkPassword('a'.repeat(15), { breachChecker: checker });
    expect(checker.seen).toBe(checker);
  });
});

describe('DEFAULT_PASSWORD_POLICY', () => {
  it('is what checkPassword applies without options', async () => {
    const { minLength, maxLength } = DEFAULT_PASSWORD_POLICY;
    expect(DEFAULT_PASSWORD_POLICY).toEqual({ minLength: 15, maxLength: 64 });
    const problems = async (length: number) => (await checkPassword('a'.repeat(length))).problems;
    expect(await problems(minLength - 1)).toEqual(['too_short']);
    expect(await problems(minLength)).toEqual([]);
    expect(await problems(maxLength)).toEqual([]);
    expect(await problems(maxLength + 1)).toEqual(['too_long']);
  });

  it('is frozen', () => {
    expect(Object.isFrozen(DEFAULT_PASSWORD_POLICY)).toBe(true);
  });
});
