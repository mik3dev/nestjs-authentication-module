import { generateKeyPairSync } from 'node:crypto';
import type { AuthClientModuleOptions, AuthModuleOptions } from '../interfaces';

/** Test-only key pairs, generated per run. Never commit or print key material. */
export interface PemPair {
  publicKey: string;
  privateKey: string;
}

export function ed25519Pair(): PemPair {
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

/** RSA pair for the RS256 cases. */
export function rsaPair(modulusLength = 2048): PemPair {
  return generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

export const testPair = ed25519Pair();

export const serverOptions: AuthModuleOptions = {
  keys: [{ privateKey: testPair.privateKey }],
  issuer: 'test-issuer',
  audience: 'test-audience',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
};

export const clientOptions: AuthClientModuleOptions = {
  keys: [{ publicKey: testPair.publicKey }],
  issuer: 'test-issuer',
  audience: 'test-audience',
};
