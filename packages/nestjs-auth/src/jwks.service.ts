import type { AuthModuleOptions } from './interfaces';

/** A public key published in the JWKS. */
export interface SigningKey {
  kid: string;
  publicKey: string;
}

/** Lists the keys published at `/.well-known/jwks.json`. */
export interface JwksService {
  getSigningKeys(): Promise<SigningKey[]>;
}

// ponytail: single static key until the phase 2 KeyStore (kid thumbprint + rotation).
export function createJwksService(options: AuthModuleOptions): JwksService {
  const keys: SigningKey[] = [{ kid: 'auth-key-1', publicKey: options.publicKey }];
  return { getSigningKeys: () => Promise.resolve(keys) };
}
