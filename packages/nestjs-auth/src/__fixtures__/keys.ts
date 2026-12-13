import { generateKeyPairSync } from 'node:crypto';
import type { AuthClientModuleOptions, AuthModuleOptions } from '../interfaces';

/** Test-only RSA key pair, generated per run. Never commit key material. */
export function rsaPair(modulusLength = 2048): { publicKey: string; privateKey: string } {
  return generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

export const testPair = rsaPair();

export const serverOptions: AuthModuleOptions = {
  ...testPair,
  issuer: 'test-issuer',
  audience: 'test-audience',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
};

export const clientOptions: AuthClientModuleOptions = {
  publicKey: testPair.publicKey,
  issuer: 'test-issuer',
  audience: 'test-audience',
};
