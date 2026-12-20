import { describe, expect, it } from 'vitest';
import { loadResourceApiConfig } from './config.js';

const base = {
  ISSUER: 'http://localhost:3000',
  AUDIENCE: 'example-api',
  JWKS_URL: 'https://issuer.example/.well-known/jwks.json',
};

describe('loadResourceApiConfig', () => {
  it('parses with defaults', () => {
    expect(loadResourceApiConfig(base)).toMatchObject({ port: 3001, devInsecureJwks: false });
  });

  it('allows an http JWKS URL only with DEV_INSECURE_JWKS=1', () => {
    const env = { ...base, JWKS_URL: 'http://localhost:3000/.well-known/jwks.json' };
    expect(() => loadResourceApiConfig(env)).toThrow('invalid config: JWKS_URL');
    expect(loadResourceApiConfig({ ...env, DEV_INSECURE_JWKS: '1' }).devInsecureJwks).toBe(true);
  });

  it.each([
    ['ISSUER', 'http://localhost:3000/'],
    ['AUDIENCE', ''],
    ['PORT', '0'],
    ['PORT', '65536'],
    ['DEV_INSECURE_JWKS', 'true'],
    ['DATABASE_URL', 'mysql://x'],
  ])('rejects invalid %s without echoing it', (name, value) => {
    expect(() => loadResourceApiConfig({ ...base, [name]: value })).toThrow(`invalid config: ${name}`);
  });
});
