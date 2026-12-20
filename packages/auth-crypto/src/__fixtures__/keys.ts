import { generateKeyPairSync, type KeyObject } from 'node:crypto';

/** Test-only keys, generated per run. Never commit key material. */
export interface PemPair {
  publicKey: string;
  privateKey: string;
}

export function ed25519Pem(): PemPair {
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

export function ecPem(namedCurve: 'P-256' | 'P-384' | 'secp256k1'): PemPair {
  return generateKeyPairSync('ec', {
    namedCurve,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

export function rsaPem(modulusLength: number): PemPair {
  return generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

/** ML-DSA-65 pair; only call where ML_DSA_SUPPORTED (Node >= 24.7). */
export function mlDsaPem(): PemPair {
  // @types/node lacks ml-dsa-65 in the generateKeyPair overloads
  return generateKeyPairSync('ml-dsa-65' as never, {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  }) as unknown as PemPair;
}

export function toJwkJson(key: KeyObject): string {
  return JSON.stringify(key.export({ format: 'jwk' }));
}
