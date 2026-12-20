import { generateKeyPairSync } from 'node:crypto';
import { KeyError } from './errors';

let supported: boolean | undefined;

function probe(): boolean {
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
    // jose signs and verifies ML-DSA through WebCrypto, so node:crypto support alone is not
    // enough: the KeyObject -> CryptoKey conversion jose performs must work too.
    privateKey.toCryptoKey({ name: 'ML-DSA-65' }, false, ['sign']);
    publicKey.toCryptoKey({ name: 'ML-DSA-65' }, false, ['verify']);
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether this Node supports ML-DSA-65 end to end (node:crypto keys and WebCrypto, Node >= 24.7).
 * Probed on first call, then memoized: importing the package does no work.
 */
export function mlDsaSupported(): boolean {
  supported ??= probe();
  return supported;
}

export const ML_DSA_GATE_MESSAGE = 'ML-DSA-65 requires Node >= 24.7.0';

/** Fails closed at boot on a Node without ML-DSA, before any key parsing. */
export function assertMlDsaSupported(): void {
  if (!mlDsaSupported()) throw new KeyError(ML_DSA_GATE_MESSAGE);
}
