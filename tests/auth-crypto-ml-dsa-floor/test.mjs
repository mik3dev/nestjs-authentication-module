// ML-DSA-65 over the built auth-crypto dist on the lowest Node that supports it (24.7.0).
// Keys are generated per run and never printed.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { importKey, localKeyResolver, signJwt, verifyJwt } from '@mik3dev/auth-crypto';

test('ESM: ML-DSA-65 importKey, signJwt, verifyJwt', async () => {
  const { privateKey } = generateKeyPairSync('ml-dsa-65', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const key = await importKey({ privateKey });
  assert.equal(key.alg, 'ML-DSA-65');
  assert.equal(key.publicJwk.kty, 'AKP');

  const options = { issuer: 'iss', audience: 'aud' };
  const token = await signJwt(key, { sub: 'u1' }, { ...options, expiresIn: 60, typ: 'at+jwt' });
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
  assert.equal(header.alg, 'ML-DSA-65');
  const payload = await verifyJwt(token, localKeyResolver([key]), {
    ...options,
    algorithms: ['ML-DSA-65'],
    typ: { values: ['at+jwt'] },
  });
  assert.equal(payload.sub, 'u1');

  const [h, p, s] = token.split('.');
  const flipped = Buffer.from(s, 'base64url');
  flipped[0] ^= 1;
  await assert.rejects(
    verifyJwt(`${h}.${p}.${flipped.toString('base64url')}`, localKeyResolver([key]), {
      ...options,
      algorithms: ['ML-DSA-65'],
      typ: { values: ['at+jwt'] },
    }),
  );
});
