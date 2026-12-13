import { generateKeyPairSync } from 'node:crypto';
import { describe, it, expect } from 'vitest';
import {
  assertAuthClientModuleOptions,
  assertAuthModuleOptions,
  MIN_RSA_MODULUS_LENGTH,
} from './options.validation';

function rsaPair(modulusLength = 2048) {
  return generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

const pair = rsaPair();
const otherPair = rsaPair();

const server = {
  privateKey: pair.privateKey,
  publicKey: pair.publicKey,
  issuer: 'auth-service',
  audience: 'orders-api',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
};

const client = { publicKey: pair.publicKey, issuer: 'auth-service', audience: 'orders-api' };

describe('assertAuthModuleOptions', () => {
  it('accepts valid options', () => {
    expect(() => assertAuthModuleOptions(server)).not.toThrow();
  });

  it.each(['900', '-1h', '500ms', '15 parsecs'])(
    'rejects expiresIn %j (not a positive timespan in seconds or more)',
    value => {
      expect(() => assertAuthModuleOptions({ ...server, accessTokenExpiresIn: value })).toThrow(
        'accessTokenExpiresIn',
      );
    },
  );

  it.each(['15m', '7d', '1 hour', '30s'])('accepts expiresIn %j', value => {
    expect(() => assertAuthModuleOptions({ ...server, accessTokenExpiresIn: value })).not.toThrow();
  });

  it('accepts numeric expiresIn', () => {
    expect(() =>
      assertAuthModuleOptions({
        ...server,
        accessTokenExpiresIn: 900,
        refreshTokenExpiresIn: 604800,
      }),
    ).not.toThrow();
  });

  it.each([null, undefined, 'x', 42])('rejects non-object options (%s)', value => {
    expect(() => assertAuthModuleOptions(value)).toThrow(/options/);
  });

  it.each(['issuer', 'audience'])('rejects empty or missing %s', field => {
    expect(() => assertAuthModuleOptions({ ...server, [field]: '' })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: '   ' })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: undefined })).toThrow(field);
  });

  it('rejects a non-string audience such as an array', () => {
    expect(() => assertAuthModuleOptions({ ...server, audience: ['a', 'b'] })).toThrow('audience');
  });

  it.each(['accessTokenExpiresIn', 'refreshTokenExpiresIn'])('requires %s', field => {
    expect(() => assertAuthModuleOptions({ ...server, [field]: undefined })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: '' })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: 0 })).toThrow(field);
  });

  it('rejects an unparsable private key without echoing it', () => {
    const err = captureError(() => assertAuthModuleOptions({ ...server, privateKey: 'not-a-key' }));
    expect(err.message).toContain('privateKey');
    expect(err.message).not.toContain('not-a-key');
  });

  it('rejects a PEM with literal \\n escapes with a hint', () => {
    const escaped = pair.privateKey.replace(/\n/g, '\\n');
    expect(() => assertAuthModuleOptions({ ...server, privateKey: escaped })).toThrow(
      /privateKey.*newline/i,
    );
  });

  it('rejects an unparsable public key', () => {
    expect(() => assertAuthModuleOptions({ ...server, publicKey: 'nope' })).toThrow('publicKey');
  });

  it(`rejects RSA keys shorter than ${MIN_RSA_MODULUS_LENGTH} bits`, () => {
    const weak = rsaPair(1024);
    expect(() =>
      assertAuthModuleOptions({
        ...server,
        privateKey: weak.privateKey,
        publicKey: weak.publicKey,
      }),
    ).toThrow(/2048/);
  });

  it('rejects non-RSA keys', () => {
    const ec = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    expect(() =>
      assertAuthModuleOptions({ ...server, privateKey: ec.privateKey, publicKey: ec.publicKey }),
    ).toThrow(/RSA/);
  });

  it('rejects a public key that does not match the private key', () => {
    expect(() => assertAuthModuleOptions({ ...server, publicKey: otherPair.publicKey })).toThrow(
      /does not match/,
    );
  });
});

describe('assertAuthClientModuleOptions', () => {
  it('accepts a public key', () => {
    expect(() => assertAuthClientModuleOptions(client)).not.toThrow();
  });

  it('accepts an https jwksUrl', () => {
    expect(() =>
      assertAuthClientModuleOptions({
        issuer: 'i',
        audience: 'a',
        jwksUrl: 'https://auth.example.com/.well-known/jwks.json',
      }),
    ).not.toThrow();
  });

  it('requires publicKey or jwksUrl', () => {
    expect(() => assertAuthClientModuleOptions({ issuer: 'i', audience: 'a' })).toThrow(
      /publicKey or jwksUrl/,
    );
  });

  it.each(['issuer', 'audience'])('rejects empty %s', field => {
    expect(() => assertAuthClientModuleOptions({ ...client, [field]: '' })).toThrow(field);
  });

  it('rejects an http jwksUrl unless explicitly allowed', () => {
    const opts = { issuer: 'i', audience: 'a', jwksUrl: 'http://auth.local/jwks.json' };
    expect(() => assertAuthClientModuleOptions(opts)).toThrow(/https/);
    expect(() =>
      assertAuthClientModuleOptions({ ...opts, allowInsecureJwksUrl: true }),
    ).not.toThrow();
  });

  it('rejects a malformed jwksUrl', () => {
    expect(() =>
      assertAuthClientModuleOptions({ issuer: 'i', audience: 'a', jwksUrl: 'not a url' }),
    ).toThrow('jwksUrl');
  });

  it('rejects a weak public key', () => {
    expect(() =>
      assertAuthClientModuleOptions({ ...client, publicKey: rsaPair(1024).publicKey }),
    ).toThrow(/2048/);
  });
});

function captureError(fn: () => void): Error {
  try {
    fn();
  } catch (error) {
    return error as Error;
  }
  throw new Error('expected function to throw');
}
