import { randomUUID, sign, type KeyObject } from 'node:crypto';
import { importKey } from '@mik3dev/auth-crypto';
import { testPair } from './keys';

const b64 = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');
const nowSec = (): number => Math.floor(Date.now() / 1000);

export interface RawTokenOptions {
  /** Ed25519 private PEM. Default: the fixture test pair. */
  privateKey?: string;
  /** Header members merged over `{ alg: 'Ed25519', kid: <thumbprint>, typ: 'at+jwt' }`. */
  header?: Record<string, unknown>;
}

/**
 * Hand-built Ed25519 JWS, so tests can craft tokens the library would never issue
 * (no exp, wrong iss, foreign kid). Claims are taken as given: nothing is added.
 */
export async function signRaw(
  claims: Record<string, unknown>,
  options: RawTokenOptions = {},
): Promise<string> {
  const key = await importKey({ privateKey: options.privateKey ?? testPair.privateKey });
  const header = { alg: key.alg, kid: key.kid, typ: 'at+jwt', ...options.header };
  const input = `${b64(header)}.${b64(claims)}`;
  const signature = sign(null, Buffer.from(input), key.privateKey as KeyObject);
  return `${input}.${signature.toString('base64url')}`;
}

/** A well-formed access-token claims set for the fixture issuer/audience, valid for five minutes. */
export function claims(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sub: 'u1',
    iss: 'test-issuer',
    aud: 'test-audience',
    iat: nowSec(),
    exp: nowSec() + 300,
    jti: randomUUID(),
    ...extra,
  };
}

export const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } });
