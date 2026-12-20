import { generateKeyPairSync } from 'node:crypto';

let supported: boolean | undefined;

/**
 * Mirrors auth-crypto's internal probe: node:crypto keygen plus the WebCrypto conversion jose
 * uses to sign and verify (Node >= 24.7). Probed on first call, then memoized.
 */
export function mlDsaSupported(): boolean {
  supported ??= (() => {
    try {
      const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
      privateKey.toCryptoKey({ name: 'ML-DSA-65' }, false, ['sign']);
      publicKey.toCryptoKey({ name: 'ML-DSA-65' }, false, ['verify']);
      return true;
    } catch {
      return false;
    }
  })();
  return supported;
}
