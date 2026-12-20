import crypto from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

const MESSAGE = '@mik3dev/auth-envelope requires Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM)';

describe('assertAvailable', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
  });

  it('passes on this Node (ML-KEM-768 + encapsulate)', async () => {
    const { assertAvailable } = await import('./availability');
    expect(() => assertAvailable()).not.toThrow();
  });

  it('throws the exact message when ml-kem-768 is missing', async () => {
    vi.spyOn(crypto, 'generateKeyPairSync').mockImplementation(() => {
      throw new TypeError('Invalid key type');
    });
    const { assertAvailable } = await import('./availability');
    expect(() => assertAvailable()).toThrow(new Error(MESSAGE));
  });

  it('throws the exact message when crypto.encapsulate is missing', async () => {
    const original = (crypto as { encapsulate?: unknown }).encapsulate;
    (crypto as { encapsulate?: unknown }).encapsulate = undefined;
    try {
      const { assertAvailable } = await import('./availability');
      expect(() => assertAvailable()).toThrow(new Error(MESSAGE));
    } finally {
      (crypto as { encapsulate?: unknown }).encapsulate = original;
    }
  });

  it('probes once, then memoizes', async () => {
    const spy = vi.spyOn(crypto, 'generateKeyPairSync');
    const { assertAvailable } = await import('./availability');
    expect(spy).not.toHaveBeenCalled(); // no work at import
    assertAvailable();
    assertAvailable();
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
