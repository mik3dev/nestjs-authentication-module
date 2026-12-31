import { generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';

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

/** ML-DSA-65 pair; only call where mlDsaSupported() (Node >= 24.7). */
export function mlDsaPem(): PemPair {
  return generateKeyPairSync('ml-dsa-65', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

/** A public RSA JWK with a real modulus and the given exponent (such a key has no private key here). */
export function rsaPublicJwk(exponent: number): Record<string, unknown> {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const hex = exponent.toString(16);
  const e = Buffer.from(hex.padStart(hex.length + (hex.length % 2), '0'), 'hex');
  return { ...publicKey.export({ format: 'jwk' }), e: e.toString('base64url') };
}

export function toJwkJson(key: KeyObject): string {
  return JSON.stringify(key.export({ format: 'jwk' }));
}

/**
 * An ML-DSA-65 PKCS#8 PEM in the seed-only form, from a random seed generated per call. Built
 * by hand so it exists on any Node: a Node that cannot generate ML-DSA keys may still parse one
 * (Node 22 with OpenSSL 3.5 does, reporting no asymmetricKeyType).
 */
export function mlDsaSeedPem(): string {
  // SEQUENCE { INTEGER 0, SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, OCTET STRING { [0] seed } }
  const prefix = Buffer.from('3034020100300b0609608648016503040312042280' + '20', 'hex');
  const der = Buffer.concat([prefix, randomBytes(32)]);
  return `-----BEGIN PRIVATE KEY-----\n${der.toString('base64')}\n-----END PRIVATE KEY-----\n`;
}
