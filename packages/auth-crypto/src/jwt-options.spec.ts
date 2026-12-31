import { beforeAll, describe, expect, it } from 'vitest';
import { ed25519Pem } from './__fixtures__/keys';
import { KeyError } from './errors';
import { localKeyResolver, signJwt, verifyJwt, type SignOptions, type TypRule } from './jwt';
import { importKey, type ManagedKey } from './keys';

const ISS = 'https://issuer.test';
const AUD = 'api';
/** Values TypeScript refuses, as they arrive from JavaScript or behind a cast. */
const NOT_NAMES: [unknown][] = [[''], [null], [5], [true], [{}], [['x']]];

let key: ManagedKey;
beforeAll(async () => {
  key = await importKey({ privateKey: ed25519Pem().privateKey });
});

const sign = (extra: object, claims: unknown = { sub: 'u1' }) =>
  signJwt(key, claims as Record<string, unknown>, {
    issuer: ISS,
    audience: AUD,
    expiresIn: 60,
    ...extra,
  } as SignOptions);

describe('signJwt refuses invalid claims and options', () => {
  it.each<[unknown]>([...NOT_NAMES, [undefined]])('issuer and audience %j', async value => {
    await expect(sign({ issuer: value })).rejects.toThrow(
      new KeyError('issuer must be a non-empty string'),
    );
    await expect(sign({ audience: value })).rejects.toThrow(
      new KeyError('audience must be a non-empty string'),
    );
  });

  it.each(NOT_NAMES)('typ and jwtId %j', async value => {
    await expect(sign({ typ: value })).rejects.toThrow(
      new KeyError('typ must be a non-empty string'),
    );
    await expect(sign({ jwtId: value })).rejects.toThrow(
      new KeyError('jwtId must be a non-empty string'),
    );
  });

  it('takes undefined for typ and jwtId as not given', async () => {
    await expect(sign({ typ: undefined, jwtId: undefined })).resolves.toEqual(expect.any(String));
  });

  it.each([['abc'], [['x']], [null], [5], [undefined]])('claims %j', async claims => {
    const run = signJwt(key, claims as never, { issuer: ISS, audience: AUD, expiresIn: 60 });
    await expect(run).rejects.toThrow(new KeyError('claims must be an object'));
  });

  it.each(NOT_NAMES)('a sub of %j', async value => {
    await expect(sign({}, { sub: value })).rejects.toThrow(
      new KeyError('sub in claims must be a non-empty string'),
    );
  });

  it.each([['1'], [null], [Number.NaN], [Number.POSITIVE_INFINITY], [new Date()]])(
    'an nbf of %j',
    async value => {
      await expect(sign({}, { sub: 'u1', nbf: value })).rejects.toThrow(
        new KeyError('nbf in claims must be a number'),
      );
    },
  );

  it('but not claims without a sub, which other verifiers may take', async () => {
    await expect(sign({}, { sid: 's1' })).resolves.toEqual(expect.any(String));
    await expect(sign({}, { sub: undefined, nbf: 1 })).resolves.toEqual(expect.any(String));
  });

  it('an exp past the safe integers', async () => {
    await expect(sign({ issuedAt: Number.MAX_SAFE_INTEGER, expiresIn: 1 })).rejects.toThrow(
      new KeyError('expiresIn must be whole seconds when issuedAt is set'),
    );
  });
});

describe('verifyJwt checks the whole typ rule', () => {
  const verify = async (typ: object) =>
    verifyJwt(await sign({ typ: 'at+jwt' }), localKeyResolver([key]), {
      issuer: ISS,
      audience: AUD,
      algorithms: ['Ed25519'],
      typ: typ as TypRule,
    });

  it('refuses a mistyped field instead of ignoring it', async () => {
    await expect(verify({ values: ['at+jwt'], allowMising: true })).rejects.toThrow(
      new KeyError('unknown typ rule field "allowMising"'),
    );
  });

  it.each([
    { values: [] },
    { values: [], allowMissing: true },
    { values: [''] },
    { values: ['at+jwt', ''] },
    { values: ['at+jwt'], allowMissing: 'yes' },
    { values: ['at+jwt'], allowMissing: null },
    { values: ['at+jwt'], allowMissing: 1 },
  ])('refuses %j', async rule => {
    await expect(verify(rule)).rejects.toThrow(KeyError);
  });

  it.each([{}, { allowMissing: true }, { allowMissing: false }, { allowMissing: undefined }])(
    'accepts a rule with %j',
    async extra => {
      await expect(verify({ values: ['at+jwt'], ...extra })).resolves.toMatchObject({ sub: 'u1' });
    },
  );
});
