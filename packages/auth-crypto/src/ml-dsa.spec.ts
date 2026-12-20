import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

const GATE = 'ML-DSA-65 requires Node >= 24.7.0';
// A fresh module instance per test, so the memoized probe runs again.
const freshModule = () => import('./ml-dsa');
// The prototype that defines toCryptoKey (KeyObject on Node 24.24, AsymmetricKeyObject on 24.7);
// absent before Node 23, where ML-DSA keys cannot be generated either.
function toCryptoKeyOwner(): KeyObject | undefined {
  const { publicKey } = generateKeyPairSync('ed25519');
  for (let p: object | null = Object.getPrototypeOf(publicKey); p; p = Object.getPrototypeOf(p)) {
    if (Object.hasOwn(p, 'toCryptoKey')) return p as KeyObject;
  }
  return undefined;
}
const owner = toCryptoKeyOwner();

afterEach(() => {
  vi.restoreAllMocks();
  vi.resetModules();
});

describe('mlDsaSupported', () => {
  it.runIf(owner !== undefined)('does no work at import and probes at most once', async () => {
    const toCryptoKey = vi.spyOn(owner as KeyObject, 'toCryptoKey');
    const { mlDsaSupported } = await freshModule();
    expect(toCryptoKey).not.toHaveBeenCalled();
    const first = mlDsaSupported();
    const calls = toCryptoKey.mock.calls.length;
    expect(mlDsaSupported()).toBe(first);
    expect(toCryptoKey.mock.calls.length).toBe(calls);
  });

  it.runIf(owner !== undefined)(
    'is false, and the gate fails closed, when the WebCrypto conversion fails',
    async () => {
      vi.spyOn(owner as KeyObject, 'toCryptoKey').mockImplementation(() => {
        throw new Error('Unrecognized algorithm name');
      });
      const { mlDsaSupported, assertMlDsaSupported } = await freshModule();
      expect(mlDsaSupported()).toBe(false);
      expect(() => assertMlDsaSupported()).toThrow(GATE);
    },
  );
});
