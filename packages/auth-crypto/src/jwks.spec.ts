import { describe, expect, it } from 'vitest';
import { toPublicJwks } from './jwks';
import { importKey, type ManagedKey } from './keys';
import { ecPem, ed25519Pem, mlDsaPem, rsaPem } from './__fixtures__/keys';
import { mlDsaSupported } from './ml-dsa';

describe('toPublicJwks', () => {
  it('toPublicJwks: one JWK per key, only public members, kid/alg/use present', async () => {
    const keys = await Promise.all([
      importKey({ privateKey: ed25519Pem().privateKey }),
      importKey({ privateKey: ecPem('P-256').privateKey }),
      importKey({ privateKey: rsaPem(2048).privateKey, alg: 'PS256' }),
    ]);
    const { keys: jwks } = toPublicJwks(keys);
    expect(jwks).toHaveLength(3);
    jwks.forEach((jwk, i) => {
      expect(jwk.kid).toBe(keys[i].kid);
      expect(jwk.alg).toBe(keys[i].alg);
      expect(jwk.use).toBe('sig');
      for (const priv of ['d', 'p', 'q', 'dp', 'dq', 'qi']) expect(jwk).not.toHaveProperty(priv);
    });
  });

  it('toPublicJwks: returns copies so callers cannot mutate key state', async () => {
    const key = await importKey({ privateKey: ed25519Pem().privateKey });
    const [copy] = toPublicJwks([key]).keys;
    expect(copy).not.toBe(key.publicJwk);
    (copy as { kid: string }).kid = 'tampered';
    expect(key.publicJwk.kid).toBe(key.kid);
  });

  it('toPublicJwks: whitelists public members and takes kid/alg/use from the key, not publicJwk', async () => {
    const real = await importKey({ privateKey: ed25519Pem().privateKey });
    const hostile = {
      ...real,
      publicJwk: {
        ...real.publicJwk,
        kid: 'spoofed',
        alg: 'RS256',
        use: 'enc',
        d: 'D',
        p: 'P',
        q: 'Q',
        dp: 'DP',
        dq: 'DQ',
        qi: 'QI',
        k: 'K',
        extra: 'X',
      },
    } as unknown as ManagedKey;
    const [jwk] = toPublicJwks([hostile]).keys;
    expect(Object.keys(jwk).sort()).toEqual(['alg', 'crv', 'kid', 'kty', 'use', 'x']);
    expect(jwk).toMatchObject({ kid: real.kid, alg: real.alg, use: 'sig' });
  });

  it.runIf(mlDsaSupported())(
    "toPublicJwks drops priv from a custom store's publicJwk",
    async () => {
      const real = await importKey({ privateKey: mlDsaPem().privateKey });
      const hostile = {
        ...real,
        publicJwk: { ...real.publicJwk, priv: 'SECRET', d: 'D' },
      } as unknown as ManagedKey;
      const [jwk] = toPublicJwks([hostile]).keys;
      expect(Object.keys(jwk).sort()).toEqual(['alg', 'kid', 'kty', 'pub', 'use']);
    },
  );
});
