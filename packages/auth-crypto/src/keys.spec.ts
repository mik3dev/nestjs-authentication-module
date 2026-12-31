import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { calculateJwkThumbprint } from 'jose';
import { describe, expect, it } from 'vitest';
import {
  ecPem,
  ed25519Pem,
  mlDsaPem,
  mlDsaSeedPem,
  rsaPem,
  rsaPublicJwk,
  toJwkJson,
} from './__fixtures__/keys';
import {
  DEFAULT_ALGORITHM,
  inferAlgorithm,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
} from './algorithms';
import { KeyError } from './errors';
import { importKey } from './keys';
import { mlDsaSupported } from './ml-dsa';

const rsa2048 = rsaPem(2048);
const rsa3072 = rsaPem(3072);

describe('algorithms', () => {
  it('has the exact allow-list and Ed25519 default', () => {
    expect([...SIGNING_ALGORITHMS]).toEqual([
      'Ed25519',
      'ES256',
      'ES384',
      'PS256',
      'RS256',
      'ML-DSA-65',
    ]);
    expect(DEFAULT_ALGORITHM).toBe('Ed25519');
  });
});

describe('importKey', () => {
  it('rejects an unknown field, naming it only when it looks like a field name', async () => {
    const pair = ed25519Pem();
    const typo = { ...pair, statuss: 'next' };
    await expect(importKey(typo)).rejects.toThrow(new KeyError('unknown key field "statuss"'));
    // Key material that ends up as a property name must not reach the message.
    const secret = { ...pair, ['A'.repeat(43)]: '' };
    await expect(importKey(secret)).rejects.toThrow(new KeyError('unknown key field'));
  });

  it.each([[null], [undefined], [[]], ['pem'], [7]])('rejects an input of %j', async input => {
    await expect(importKey(input as never)).rejects.toThrow(
      new KeyError('key fields must be an object'),
    );
  });

  it('accepts a class instance with fields of its own, such as a database row', async () => {
    class KeyRow {
      readonly id = 7;
      readonly privateKey = ed25519Pem().privateKey;
    }
    expect((await importKey(new KeyRow())).alg).toBe('Ed25519');
  });

  it('imports an Ed25519 PEM pair, infers alg Ed25519, kid equals calculateJwkThumbprint(publicJwk)', async () => {
    const pair = ed25519Pem();
    const key = await importKey(pair);
    const { kid, alg, use, ...members } = key.publicJwk;
    expect(key.alg).toBe('Ed25519');
    expect(key.status).toBe('active');
    expect(key.privateKey).toBeDefined();
    expect(alg).toBe('Ed25519');
    expect(use).toBe('sig');
    expect(kid).toBe(key.kid);
    expect(kid).toBe(await calculateJwkThumbprint(members));
  });

  it('imports a PEM private key from bytes, which the caller can zero afterwards', async () => {
    const pair = ed25519Pem();
    const expected = await importKey({ privateKey: pair.privateKey });
    // An offset into a larger buffer: only the view may be read.
    const pool = Buffer.from(`xx${pair.privateKey}yy`);
    const buffer = pool.subarray(2, -2);
    const key = await importKey({ privateKey: buffer });
    expect(key.kid).toBe(expected.kid);
    expect(buffer.toString()).toBe(pair.privateKey); // zeroing is the caller's decision
    pool.fill(0);
    expect(key.privateKey?.export({ type: 'pkcs8', format: 'pem' })).toBe(pair.privateKey);

    const plain = new Uint8Array(Buffer.from(pair.privateKey));
    expect((await importKey({ privateKey: plain, publicKey: pair.publicKey })).kid).toBe(key.kid);
    await expect(
      importKey({ privateKey: plain, publicKey: ed25519Pem().publicKey }),
    ).rejects.toThrow(/does not match publicKey/);
  });

  it('takes nothing but a PEM as bytes, and never echoes them', async () => {
    const jwk = toJwkJson(createPrivateKey(ed25519Pem().privateKey));
    const { publicKey } = ed25519Pem();
    for (const text of ['', 'garbage-secret', jwk, publicKey]) {
      await expect(importKey({ privateKey: Buffer.from(text) })).rejects.toThrow(
        new KeyError('privateKey given as bytes must be a PEM private key'),
      );
    }
    await expect(importKey({ privateKey: [1, 2] as never })).rejects.toBeInstanceOf(KeyError);
    await expect(importKey({ publicKey: Buffer.from(publicKey) as never })).rejects.toThrow(
      new KeyError('publicKey must be a non-empty PEM or JWK JSON string'),
    );
  });

  it('imports a private key alone and derives the public key', async () => {
    const pair = ed25519Pem();
    const key = await importKey({ privateKey: pair.privateKey });
    expect(key.publicKey.export({ type: 'spki', format: 'pem' })).toBe(pair.publicKey);
    expect(key.privateKey).toBeDefined();
  });

  it('drops the privateKey of a retiring key, after checking it', async () => {
    const { privateKey } = ed25519Pem();
    const key = await importKey({ privateKey, status: 'retiring' });
    expect(key.privateKey).toBeUndefined();
    expect(key.publicKey.equals(createPublicKey(privateKey))).toBe(true);
    await expect(
      importKey({ privateKey, publicKey: ed25519Pem().publicKey, status: 'retiring' }),
    ).rejects.toThrow('privateKey does not match publicKey');
  });

  it('returns a frozen key: what the JWKS publishes cannot be changed by accident', async () => {
    const key = await importKey(rsa2048);
    expect(Object.isFrozen(key)).toBe(true);
    expect(Object.isFrozen(key.publicJwk)).toBe(true);
    expect(key.warnings).toHaveLength(1);
    expect(Object.isFrozen(key.warnings)).toBe(true);
  });

  it('imports a public key alone (verification-only key, no privateKey)', async () => {
    const key = await importKey({ publicKey: ed25519Pem().publicKey, status: 'retiring' });
    expect(key.privateKey).toBeUndefined();
    expect(key.status).toBe('retiring');
  });

  it('accepts JWK JSON strings as well as PEM', async () => {
    const pair = ecPem('P-256');
    const fromPem = await importKey(pair);
    const fromJwk = await importKey({
      privateKey: toJwkJson(createPrivateKey(pair.privateKey)),
      publicKey: toJwkJson(createPublicKey(pair.publicKey)),
    });
    expect(fromJwk.kid).toBe(fromPem.kid);
    const pubOnly = await importKey({ publicKey: toJwkJson(createPublicKey(pair.publicKey)) });
    expect(pubOnly.kid).toBe(fromPem.kid);
  });

  it('infers ES256 for P-256 and ES384 for P-384', async () => {
    expect((await importKey(ecPem('P-256'))).alg).toBe('ES256');
    const es384 = await importKey(ecPem('P-384'));
    expect(es384.alg).toBe('ES384');
    expect(es384.publicJwk.crv).toBe('P-384');
  });

  it('infers RS256 for RSA and accepts explicit PS256', async () => {
    expect((await importKey(rsa3072)).alg).toBe('RS256');
    expect((await importKey({ ...rsa3072, alg: 'PS256' })).alg).toBe('PS256');
  });

  it('rejects a key whose type does not match alg', async () => {
    await expect(importKey({ ...ed25519Pem(), alg: 'ES256' })).rejects.toThrow(KeyError);
    await expect(importKey({ ...ed25519Pem(), alg: 'ES256' })).rejects.toThrow(
      /does not match alg ES256/,
    );
    await expect(importKey({ ...ecPem('P-256'), alg: 'ES384' })).rejects.toThrow(
      /does not match alg ES384/,
    );
    await expect(importKey({ ...rsa3072, alg: 'ES256' })).rejects.toThrow(
      /does not match alg ES256/,
    );
  });

  it('rejects EC curves outside the allow-list', async () => {
    await expect(importKey(ecPem('secp256k1'))).rejects.toThrow(KeyError);
  });

  it('rejects RSA < 2048', async () => {
    await expect(importKey(rsaPem(1024))).rejects.toThrow(KeyError);
    await expect(importKey(rsaPem(1024))).rejects.toThrow(/at least 2048/);
  });

  it.each([1, 2, 3, 65_535, 65_536])('rejects an RSA public exponent of %i', async exponent => {
    const publicKey = JSON.stringify(rsaPublicJwk(exponent));
    await expect(importKey({ publicKey })).rejects.toThrow(
      new KeyError('RSA public exponent must be odd and at least 65537'),
    );
  });

  it('rejects a private RSA key with public exponent 3, and accepts 65537', async () => {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 3 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    await expect(importKey({ privateKey: pem })).rejects.toThrow(/public exponent/);
    const publicKey = JSON.stringify(rsaPublicJwk(65_537));
    await expect(importKey({ publicKey })).resolves.toMatchObject({ alg: 'RS256' });
  });

  it('warns for RSA 2048 only', async () => {
    const weak = await importKey(rsa2048);
    expect(weak.warnings).toHaveLength(1);
    expect(weak.warnings[0]).toMatch(/3072/);
    expect((await importKey(rsa3072)).warnings).toEqual([]);
  });

  it('rejects a mismatched private/public pair', async () => {
    const err = importKey({
      privateKey: ed25519Pem().privateKey,
      publicKey: ed25519Pem().publicKey,
    });
    await expect(err).rejects.toThrow(KeyError);
    await expect(err).rejects.toThrow(/does not match/);
  });

  it('rejects an alg outside the allow-list', async () => {
    const input = { ...ed25519Pem(), alg: 'HS256' as never };
    await expect(importKey(input)).rejects.toThrow(KeyError);
    await expect(importKey({ ...ed25519Pem(), alg: 'EdDSA' as never })).rejects.toThrow(KeyError);
  });

  it('rejects literal "\\n" sequences with a hint', async () => {
    const pair = ed25519Pem();
    const escaped = pair.privateKey.replace(/\n/g, '\\n');
    const err = importKey({ privateKey: escaped });
    await expect(err).rejects.toThrow(KeyError);
    await expect(err).rejects.toThrow(
      'privateKey contains literal "\\n" sequences; replace them with real newlines',
    );
    await expect(importKey({ publicKey: pair.publicKey.replace(/\n/g, '\\n') })).rejects.toThrow(
      /publicKey contains literal/,
    );
  });

  it('error messages never contain key material', async () => {
    const ed = ed25519Pem();
    const garbage =
      '-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----';
    const cases: Array<[string, Parameters<typeof importKey>[0]]> = [
      ['type mismatch', { ...ed, alg: 'ES256' }],
      ['curve', ecPem('secp256k1')],
      ['small rsa', rsaPem(1024)],
      ['pair mismatch', { privateKey: ed.privateKey, publicKey: ed25519Pem().publicKey }],
      ['bad alg', { ...ed, alg: 'HS256' as never }],
      ['literal newline', { privateKey: ed.privateKey.replace(/\n/g, '\\n') }],
      ['garbage', { privateKey: garbage }],
      ['bad json', { privateKey: '{"kty":"OKP","d":"' + 'Z'.repeat(60) + '"' }],
    ];
    for (const [name, input] of cases) {
      const err = await importKey(input).then(
        () => null,
        (e: unknown) => e as Error,
      );
      expect(err, name).toBeInstanceOf(KeyError);
      const msg = err!.message;
      for (const value of [input.privateKey, input.publicKey]) {
        if (typeof value !== 'string') continue;
        for (let i = 0; i + 40 <= value.length; i++) {
          expect(msg.includes(value.slice(i, i + 40)), name).toBe(false);
        }
      }
    }
  });

  it('publicJwk carries only public members', async () => {
    for (const pair of [ed25519Pem(), ecPem('P-256'), rsa3072]) {
      const jwk = (await importKey(pair)).publicJwk as unknown as Record<string, unknown>;
      for (const m of ['d', 'p', 'q', 'dp', 'dq', 'qi']) expect(jwk).not.toHaveProperty(m);
      expect(jwk.kid).toEqual(expect.any(String));
      expect(jwk.alg).toEqual(expect.any(String));
      expect(jwk.use).toBe('sig');
    }
  });

  it('rejects input with neither privateKey nor publicKey', async () => {
    await expect(importKey({})).rejects.toThrow(KeyError);
    await expect(importKey({})).rejects.toThrow(/privateKey or publicKey/);
  });

  it('rejects an invalid status and a non-key string', async () => {
    await expect(importKey({ ...ed25519Pem(), status: 'revoked' as never })).rejects.toThrow(
      /status/,
    );
    await expect(importKey({ publicKey: 'nope' })).rejects.toThrow(/not a valid/);
    await expect(importKey({ publicKey: '' })).rejects.toThrow(/publicKey/);
  });

  it('rejects a symmetric JWK', async () => {
    await expect(importKey({ publicKey: '{"kty":"oct","k":"AAAA"}' })).rejects.toThrow(KeyError);
  });
});

describe('importKey: private key material in publicKey', () => {
  const members = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

  it('rejects a PKCS#8 PEM passed as publicKey, naming the field only', async () => {
    const { privateKey } = ed25519Pem();
    const err = await importKey({ publicKey: privateKey }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeyError);
    expect((err as Error).message).toContain('publicKey');
    expect((err as Error).message).not.toContain('PRIVATE KEY');
    expect((err as Error).message).not.toContain(privateKey.split('\n')[1]);
  });

  it('rejects a private JWK passed as publicKey, naming the field only', async () => {
    const jwk = toJwkJson(createPrivateKey(ed25519Pem().privateKey));
    const d = (JSON.parse(jwk) as { d: string }).d;
    const err = await importKey({ publicKey: jwk }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeyError);
    expect((err as Error).message).toContain('publicKey');
    expect((err as Error).message).not.toContain(d);
  });

  it.each(members)('rejects a publicKey JWK carrying member %s', async m => {
    const pub = JSON.parse(toJwkJson(createPublicKey(ed25519Pem().publicKey))) as object;
    await expect(importKey({ publicKey: JSON.stringify({ ...pub, [m]: 'AAAA' }) })).rejects.toThrow(
      KeyError,
    );
  });

  it('still accepts privateKey + matching publicKey', async () => {
    await expect(importKey(ed25519Pem())).resolves.toBeDefined();
  });

  describe('kid', () => {
    it('kid option overrides the thumbprint', async () => {
      const key = await importKey({ ...ed25519Pem(), kid: 'my-kid' });
      expect(key.kid).toBe('my-kid');
      expect(key.publicJwk.kid).toBe('my-kid');
    });

    it("a JWK input's own kid is kept", async () => {
      const pair = ed25519Pem();
      const pub = JSON.parse(toJwkJson(createPublicKey(pair.publicKey))) as object;
      const fromPublic = await importKey({
        publicKey: JSON.stringify({ ...pub, kid: 'third-party' }),
      });
      expect(fromPublic.kid).toBe('third-party');
      const priv = JSON.parse(toJwkJson(createPrivateKey(pair.privateKey))) as object;
      const fromPrivate = await importKey({
        privateKey: JSON.stringify({ ...priv, kid: 'from-private' }),
      });
      expect(fromPrivate.kid).toBe('from-private');
    });

    it('rejects privateKey and publicKey JWKs whose kids differ', async () => {
      const pair = ed25519Pem();
      const pub = JSON.parse(toJwkJson(createPublicKey(pair.publicKey))) as object;
      const priv = JSON.parse(toJwkJson(createPrivateKey(pair.privateKey))) as object;
      const input = {
        privateKey: JSON.stringify({ ...priv, kid: 'a' }),
        publicKey: JSON.stringify({ ...pub, kid: 'b' }),
      };
      const error = await importKey(input).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(KeyError);
      expect((error as Error).message).toMatch(/kid/);
      await expect(
        importKey({ ...input, publicKey: JSON.stringify({ ...pub, kid: 'a' }) }),
      ).resolves.toMatchObject({ kid: 'a' });
    });

    it('ignores a non-string JWK kid and falls back to the thumbprint', async () => {
      const pub = JSON.parse(toJwkJson(createPublicKey(ed25519Pem().publicKey))) as object;
      const key = await importKey({ publicKey: JSON.stringify({ ...pub, kid: 42 }) });
      expect(key.kid).toBe(
        await calculateJwkThumbprint({
          kty: key.publicJwk.kty,
          x: key.publicJwk.x,
          crv: key.publicJwk.crv,
        } as never),
      );
    });

    it('kid option wins over the JWK kid', async () => {
      const pub = JSON.parse(toJwkJson(createPublicKey(ed25519Pem().publicKey))) as object;
      const key = await importKey({
        publicKey: JSON.stringify({ ...pub, kid: 'jwk' }),
        kid: 'option',
      });
      expect(key.kid).toBe('option');
    });

    it('rejects an empty, non-string or >256-char kid', async () => {
      const pair = ed25519Pem();
      for (const kid of ['', 42, null, {}, 'x'.repeat(257)]) {
        await expect(importKey({ ...pair, kid: kid as never })).rejects.toThrow(/kid/);
      }
      const pub = JSON.parse(toJwkJson(createPublicKey(pair.publicKey))) as object;
      await expect(importKey({ publicKey: JSON.stringify({ ...pub, kid: '' }) })).rejects.toThrow(
        /kid/,
      );
      await expect(importKey({ ...pair, kid: 'x'.repeat(256) })).resolves.toBeDefined();
    });
  });
});

describe('importKey: metadata of a JWK', () => {
  const pair = ed25519Pem();
  const pub = JSON.parse(toJwkJson(createPublicKey(pair.publicKey))) as object;
  const priv = JSON.parse(toJwkJson(createPrivateKey(pair.privateKey))) as object;
  const rsa = JSON.parse(toJwkJson(createPublicKey(rsa3072.publicKey))) as object;

  const fromPublic = (members: object, alg?: SigningAlgorithm) =>
    importKey({ publicKey: JSON.stringify({ ...pub, ...members }), alg });
  const fromPrivate = (members: object, alg?: SigningAlgorithm) =>
    importKey({ privateKey: JSON.stringify({ ...priv, ...members }), alg });

  it.each([['enc'], [''], [null], [['sig']]])('rejects use %j', async use => {
    await expect(fromPublic({ use })).rejects.toThrow(
      new KeyError('use of the publicKey JWK must be sig'),
    );
    await expect(fromPrivate({ use })).rejects.toThrow(
      new KeyError('use of the privateKey JWK must be sig'),
    );
  });

  it.each([[[]], [['encrypt']], [['deriveKey', 'wrapKey']], ['sign verify'], [null]])(
    'rejects key_ops %j',
    async key_ops => {
      await expect(fromPublic({ key_ops })).rejects.toThrow(
        new KeyError('key_ops of the publicKey JWK must include verify'),
      );
      await expect(fromPrivate({ key_ops })).rejects.toThrow(
        new KeyError('key_ops of the privateKey JWK must include sign'),
      );
    },
  );

  it('needs verify for a public JWK and sign for a private one', async () => {
    await expect(fromPublic({ key_ops: ['sign'] })).rejects.toThrow(/key_ops/);
    await expect(fromPrivate({ key_ops: ['verify'] })).rejects.toThrow(/key_ops/);
    await expect(fromPublic({ use: 'sig', key_ops: ['verify'] })).resolves.toBeDefined();
    await expect(fromPrivate({ use: 'sig', key_ops: ['sign'] })).resolves.toBeDefined();
  });

  it.each([['ES256'], ['RS256'], ['none'], [''], [null], [1]])(
    'rejects alg %j on an Ed25519 JWK, configured or inferred',
    async jwkAlg => {
      await expect(fromPublic({ alg: jwkAlg }, 'Ed25519')).rejects.toThrow(
        new KeyError('alg of the publicKey JWK does not match alg Ed25519'),
      );
      await expect(fromPrivate({ alg: jwkAlg }, 'Ed25519')).rejects.toThrow(
        new KeyError('alg of the privateKey JWK does not match alg Ed25519'),
      );
      await expect(fromPublic({ alg: jwkAlg })).rejects.toThrow(KeyError);
      await expect(fromPrivate({ alg: jwkAlg })).rejects.toThrow(KeyError);
    },
  );

  it.each(['Ed25519', 'EdDSA'])('accepts alg %s on an Ed25519 JWK', async alg => {
    await expect(fromPublic({ alg })).resolves.toMatchObject({ alg: 'Ed25519' });
    await expect(fromPrivate({ alg }, 'Ed25519')).resolves.toMatchObject({ alg: 'Ed25519' });
  });

  it('never uses an RSA JWK with another alg than its own', async () => {
    const importRsa = (jwkAlg: string, alg?: SigningAlgorithm) =>
      importKey({ publicKey: JSON.stringify({ ...rsa, alg: jwkAlg }), alg });
    await expect(importRsa('PS256', 'RS256')).rejects.toThrow(KeyError);
    // Nobody wrote RS256 here, so the message says where it comes from and what to do.
    await expect(importRsa('PS256')).rejects.toThrow(
      new KeyError(
        'alg of the publicKey JWK is not RS256, the default for this key; set the alg option, or remove alg from the JWK',
      ),
    );
    await expect(importRsa('PS256', 'PS256')).resolves.toMatchObject({ alg: 'PS256' });
    for (const alg of ['RSA-OAEP-256', 'RS512', 'EdDSA']) {
      await expect(importRsa(alg)).rejects.toThrow(KeyError);
    }
  });

  it('checks both JWKs of a pair, and imports what WebCrypto exports', async () => {
    const input = (members: object) => ({
      privateKey: JSON.stringify({ ...priv, alg: 'Ed25519', key_ops: ['sign'], ext: true }),
      publicKey: JSON.stringify({ ...pub, alg: 'Ed25519', key_ops: ['verify'], ...members }),
    });
    await expect(importKey(input({}))).resolves.toBeDefined();
    await expect(importKey(input({ use: 'enc' }))).rejects.toThrow(/use of the publicKey JWK/);
  });
});

const GATE_MESSAGE = 'ML-DSA-65 requires Node >= 24.7.0';
const GATE = /ML-DSA-65 requires Node >= 24\.7\.0/;

describe('ML-DSA-65 keys', () => {
  it.runIf(mlDsaSupported())('imports an ML-DSA-65 private PEM and infers alg', async () => {
    const key = await importKey({ privateKey: mlDsaPem().privateKey });
    expect(key.alg).toBe('ML-DSA-65');
    expect(key.publicJwk.kty).toBe('AKP');
    expect(key.publicJwk).toHaveProperty('pub');
    expect(key.publicJwk).not.toHaveProperty('priv');
    expect(key.privateKey).toBeDefined();
  });

  it.runIf(mlDsaSupported())('imports an AKP public JWK', async () => {
    const pair = mlDsaPem();
    const jwk = toJwkJson(createPublicKey(pair.publicKey));
    const key = await importKey({ publicKey: jwk });
    expect(key.alg).toBe('ML-DSA-65');
    expect(key.privateKey).toBeUndefined();
    const fromPem = await importKey({ publicKey: pair.publicKey });
    expect(key.kid).toBe(fromPem.kid);
  });

  it.runIf(mlDsaSupported())('kid is the RFC 7638 thumbprint', async () => {
    const key = await importKey({ privateKey: mlDsaPem().privateKey });
    const { kty, alg, pub } = key.publicJwk as unknown as Record<string, string>;
    expect(key.kid).toBe(await calculateJwkThumbprint({ kty, alg, pub }));
  });

  it.runIf(mlDsaSupported())('refuses a publicKey JWK carrying priv', async () => {
    const privJwk = toJwkJson(createPrivateKey(mlDsaPem().privateKey));
    await expect(importKey({ publicKey: privJwk })).rejects.toThrow(
      'publicKey must be a public key; it contains private key material',
    );
  });

  it.runIf(mlDsaSupported())('rejects alg ML-DSA-65 with an Ed25519 key', async () => {
    await expect(
      importKey({ privateKey: ed25519Pem().privateKey, alg: 'ML-DSA-65' }),
    ).rejects.toThrow('key does not match alg ML-DSA-65');
  });

  it.runIf(mlDsaSupported())('rejects alg Ed25519 with an ML-DSA key', async () => {
    await expect(importKey({ privateKey: mlDsaPem().privateKey, alg: 'Ed25519' })).rejects.toThrow(
      'key does not match alg Ed25519',
    );
  });

  it.runIf(!mlDsaSupported())('importKey of an AKP JWK throws the gate message', async () => {
    const akp = JSON.stringify({ kty: 'AKP', alg: 'ML-DSA-65', pub: 'AAAA' });
    await expect(importKey({ publicKey: akp })).rejects.toThrow(GATE);
    await expect(importKey({ privateKey: akp })).rejects.toThrow(GATE);
  });

  it.runIf(!mlDsaSupported())(
    "importKey({ alg: 'ML-DSA-65' }) throws the gate message",
    async () => {
      await expect(
        importKey({ privateKey: ed25519Pem().privateKey, alg: 'ML-DSA-65' }),
      ).rejects.toThrow(GATE);
    },
  );

  it('inferAlgorithm maps ml-dsa-65 to ML-DSA-65', () => {
    expect(inferAlgorithm('ml-dsa-65', undefined)).toBe('ML-DSA-65');
  });

  it.runIf(mlDsaSupported())('imports a seed-form ML-DSA-65 PEM', async () => {
    const key = await importKey({ privateKey: mlDsaSeedPem() });
    expect(key.alg).toBe('ML-DSA-65');
  });

  it.runIf(mlDsaSupported())('refuses another ML-DSA parameter set (ml-dsa-44)', async () => {
    const { privateKey } = generateKeyPairSync('ml-dsa-44', {
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    await expect(importKey({ privateKey })).rejects.toThrow(
      new KeyError('key type or curve is not supported'),
    );
  });

  it.runIf(!mlDsaSupported())(
    'an ML-DSA PEM without alg fails with a KeyError, never a raw Error',
    async () => {
      const pem = mlDsaSeedPem();
      // OpenSSL >= 3.5 (Node 22.20+) parses ML-DSA although this Node has no key type for it.
      let parseable = true;
      try {
        createPrivateKey(pem);
      } catch {
        parseable = false;
      }
      const error = await importKey({ privateKey: pem }).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(KeyError);
      expect((error as Error).message).toBe(
        parseable ? GATE_MESSAGE : 'privateKey is not a valid PEM or JWK key',
      );
      if (parseable) {
        const publicKey = createPublicKey(pem).export({ type: 'spki', format: 'pem' }) as string;
        await expect(importKey({ publicKey })).rejects.toThrow(new KeyError(GATE_MESSAGE));
      }
    },
  );
});
