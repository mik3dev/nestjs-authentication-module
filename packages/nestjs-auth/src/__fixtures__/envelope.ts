import * as crypto from 'node:crypto';

let supported: boolean | undefined;

/**
 * Mirrors auth-envelope's runtime gate: ML-KEM-768 keygen plus `crypto.encapsulate`
 * (Node >= 24.7 with OpenSSL >= 3.5). Probed on first call, then memoized.
 */
export function envelopeSupported(): boolean {
  supported ??= (() => {
    try {
      const encapsulate = (crypto as { encapsulate?: (key: crypto.KeyObject) => unknown })
        .encapsulate;
      if (typeof encapsulate !== 'function') return false;
      const { publicKey } = crypto.generateKeyPairSync('ml-kem-768' as never);
      encapsulate(publicKey as unknown as crypto.KeyObject);
      return true;
    } catch {
      return false;
    }
  })();
  return supported;
}
