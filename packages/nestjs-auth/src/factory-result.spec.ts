import { describe, expect, it } from 'vitest';
import { awaitFactoryResult } from './factory-result';

const invalid = (): never => {
  throw new Error('invalid');
};

describe('awaitFactoryResult', () => {
  it('returns primitives and plain objects as they are', async () => {
    const o = { a: 1 };
    await expect(awaitFactoryResult(o, invalid)).resolves.toBe(o);
    await expect(awaitFactoryResult(null, invalid)).resolves.toBeNull();
    await expect(awaitFactoryResult(42, invalid)).resolves.toBe(42);
  });

  it('awaits a promise and propagates its rejection unchanged', async () => {
    await expect(awaitFactoryResult(Promise.resolve(7), invalid)).resolves.toBe(7);
    await expect(awaitFactoryResult(Promise.reject(new Error('boom')), invalid)).rejects.toThrow(
      /^boom$/,
    );
  });

  it('maps a revoked Proxy or a throwing then getter to invalid()', async () => {
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    await expect(awaitFactoryResult(proxy, invalid)).rejects.toThrow(/^invalid$/);
    const getter = Object.defineProperty({}, 'then', {
      get() {
        throw new Error('getter');
      },
    });
    await expect(awaitFactoryResult(getter, invalid)).rejects.toThrow(/^invalid$/);
  });
});
