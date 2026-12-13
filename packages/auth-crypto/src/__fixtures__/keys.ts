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

export function toJwkJson(key: KeyObject): string {
  return JSON.stringify(key.export({ format: 'jwk' }));
}
