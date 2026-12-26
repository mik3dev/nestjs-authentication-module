import { describe, expect, it } from 'vitest';
import { SIGNING_ALGORITHMS } from './algorithms';
import { localKeyResolver, verifyJwt } from './jwt';
import { importKey } from './keys';
import { mlDsaSupported } from './ml-dsa';
import { JWS_VECTORS } from './__fixtures__/jws-vectors';

const OPTIONS = {
  issuer: 'https://issuer.test',
  audience: 'api',
  algorithms: SIGNING_ALGORITHMS,
  typ: { values: ['at+jwt'] },
};

/** Flips one bit of the byte at `index` (negative counts from the end) of the token's signature. */
function flipSignatureBit(token: string, index: number): string {
  const [header, payload, signature] = token.split('.');
  const bytes = Buffer.from(signature, 'base64url');
  const at = index < 0 ? bytes.length + index : index;
  const changed = Buffer.from(bytes.map((b, i) => (i === at ? b ^ 1 : b)));
  return [header, payload, changed.toString('base64url')].join('.');
}

describe('tokens signed by an independent implementation', () => {
  it('has one vector per supported algorithm', () => {
    expect(JWS_VECTORS.map(v => v.alg).sort()).toEqual([...SIGNING_ALGORITHMS].sort());
  });

  describe.each(JWS_VECTORS)('$alg', ({ alg, jwk, token }) => {
    const run = it.skipIf(alg === 'ML-DSA-65' && !mlDsaSupported());

    run('is accepted, and the kid is the thumbprint the signer computed', async () => {
      const key = await importKey({ publicKey: jwk, alg });
      const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()) as object;
      expect(header).toEqual({ alg, kid: key.kid, typ: 'at+jwt' });
      await expect(verifyJwt(token, localKeyResolver([key]), OPTIONS)).resolves.toEqual({
        iss: 'https://issuer.test',
        aud: 'api',
        sub: 'vector',
        iat: 1767225600,
        exp: 253402300799,
      });
    });

    run.each([0, -1])('is rejected with one bit of signature byte %i changed', async index => {
      const key = await importKey({ publicKey: jwk, alg });
      const forged = flipSignatureBit(token, index);
      await expect(verifyJwt(forged, localKeyResolver([key]), OPTIONS)).rejects.toMatchObject({
        name: 'TokenError',
        cause: { code: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED' },
      });
    });
  });
});
