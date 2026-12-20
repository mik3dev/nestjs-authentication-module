import { generateKeyPairSync } from 'node:crypto';
import { KeyError } from './errors';

function probe(): boolean {
  try {
    // @types/node lacks ml-dsa-65 in the generateKeyPair overloads
    generateKeyPairSync('ml-dsa-65' as never);
    return true;
  } catch {
    return false;
  }
}

/** Whether this Node supports ML-DSA-65 (Node >= 24.7). Probed once, at import. */
export const ML_DSA_SUPPORTED: boolean = probe();

/** Fails closed at boot on a Node without ML-DSA, before any key parsing. */
export function assertMlDsaSupported(): void {
  if (!ML_DSA_SUPPORTED) throw new KeyError('ML-DSA-65 requires Node >= 24.7.0');
}
