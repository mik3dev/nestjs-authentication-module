import { describe, expect, it } from 'vitest';
import { zeroSecretFields } from './zero-secrets';

describe('zeroSecretFields', () => {
  it('does not use a replaced Array.prototype[Symbol.iterator]', () => {
    const secret = new Uint8Array(32).fill(7);
    const options = { hasher: { peppers: [{ secret }] } };
    const original = Array.prototype[Symbol.iterator];
    Array.prototype[Symbol.iterator] = function () {
      throw new Error('iterator detail');
    } as unknown as typeof original;
    try {
      zeroSecretFields(options, ['hasher', 'peppers'], ['secret']);
    } finally {
      Array.prototype[Symbol.iterator] = original;
    }
    expect(secret.every(b => b === 0)).toBe(true);
  });

  it('skips a throwing element and zeroes the others', () => {
    const a = new Uint8Array(4).fill(1);
    const b = new Uint8Array(4).fill(1);
    const list: unknown[] = [{ key: a }, undefined, { key: b }];
    Object.defineProperty(list, 1, {
      get() {
        throw new Error('element detail');
      },
    });
    zeroSecretFields({ keks: list }, ['keks'], ['key']);
    expect(a.every(x => x === 0)).toBe(true);
    expect(b.every(x => x === 0)).toBe(true);
  });

  it('ignores a non-array list and a Proxy whose length trap throws', () => {
    expect(() => zeroSecretFields({ keks: 'x' }, ['keks'], ['key'])).not.toThrow();
    const proxy = new Proxy([], {
      getOwnPropertyDescriptor() {
        throw new Error('trap');
      },
    });
    expect(() => zeroSecretFields({ keks: proxy }, ['keks'], ['key'])).not.toThrow();
  });
});
