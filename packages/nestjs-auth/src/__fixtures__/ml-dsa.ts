import { generateKeyPairSync } from 'node:crypto';

/** True when this Node/OpenSSL can generate ML-DSA-65 keys (Node >= 24.7 with OpenSSL >= 3.5). */
export const ML_DSA_SUPPORTED = (() => {
  try {
    // @types/node lacks ml-dsa-65 in the generateKeyPair overloads
    generateKeyPairSync('ml-dsa-65' as never);
    return true;
  } catch {
    return false;
  }
})();
