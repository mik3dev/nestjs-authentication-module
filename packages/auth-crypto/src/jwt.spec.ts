import { inspect } from 'node:util';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { CompactSign, decodeProtectedHeader, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import { SIGNING_ALGORITHMS, type SigningAlgorithm } from './algorithms';
import { KeyError, KeysUnavailableError, TokenError } from './errors';
import { signJwt, keyStoreResolver, localKeyResolver, verifyJwt, type VerifyOptions } from './jwt';
import { importKey, type ManagedKey } from './keys';
import { MemoryKeyStore } from './key-store';
import { ecPem, ed25519Pem, mlDsaPem, rsaPem, type PemPair } from './__fixtures__/keys';
import { mlDsaSupported } from './ml-dsa';

const ISS = 'https://issuer.test';
const AUD = 'api';

function pemFor(alg: SigningAlgorithm): PemPair {
  if (alg === 'Ed25519') return ed25519Pem();
  if (alg === 'ES256') return ecPem('P-256');
  if (alg === 'ES384') return ecPem('P-384');
  if (alg === 'ML-DSA-65') return mlDsaPem();
  return rsaPem(2048);
}

async function keyFor(alg: SigningAlgorithm): Promise<ManagedKey> {
  return importKey({ privateKey: pemFor(alg).privateKey, alg });
}

function opts(key: ManagedKey, extra: Partial<VerifyOptions> = {}): VerifyOptions {
  return { issuer: ISS, audience: AUD, algorithms: [key.alg], typ: 'any', ...extra };
}

const sign = (
  key: ManagedKey,
  claims: Record<string, unknown> = { sub: 'u1' },
  expiresIn: number | string = 60,
) => signJwt(key, claims, { issuer: ISS, audience: AUD, expiresIn });

/** Independent token builder (does not use signJwt). */
async function rawToken(
  key: ManagedKey,
  claims: Record<string, unknown>,
  build: (jwt: SignJWT) => SignJWT = jwt => jwt,
): Promise<string> {
  const jwt = new SignJWT(claims).setProtectedHeader({ alg: key.alg, kid: key.kid });
  return build(jwt).sign(key.privateKey!);
}

/** A token with any `sub`: `signJwt` refuses a wrong one. */
const withSub = (key: ManagedKey, sub: unknown) =>
  rawToken(key, { sub }, jwt => jwt.setIssuer(ISS).setAudience(AUD).setExpirationTime('1m'));

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');

describe('signJwt', () => {
  it('signJwt: header is { alg, kid, typ: JWT }; iss, aud, iat, exp set; number expiresIn means seconds from now', async () => {
    const key = await keyFor('Ed25519');
    const before = Math.floor(Date.now() / 1000);
    const token = await sign(key, { sub: 'u1', iss: 'evil', aud: 'evil', exp: 1 }, 90);
    expect(decodeProtectedHeader(token)).toEqual({ alg: 'Ed25519', kid: key.kid, typ: 'JWT' });
    const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    expect(payload.sub).toBe('u1');
    expect(payload.iss).toBe(ISS);
    expect(payload.aud).toBe(AUD);
    expect(payload.iat).toBeGreaterThanOrEqual(before);
    expect(payload.exp - payload.iat).toBe(90);
  });

  it('signJwt: accepts a jose timespan string', async () => {
    const key = await keyFor('ES256');
    const token = await sign(key, { sub: 'u1' }, '15m');
    const p = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    expect(p.exp - p.iat).toBe(900);
  });

  it.each([90, 1, 7 * 86_400])(
    'signJwt: issuedAt sets iat exactly and exp = issuedAt + expiresIn (%s s)',
    async expiresIn => {
      const key = await keyFor('Ed25519');
      // Far from the wall clock, so a Date.now()-based iat/exp cannot pass by accident.
      const issuedAt = 1_000_000_000;
      const token = await signJwt(
        key,
        { sub: 'u1', iat: 5, exp: 6 },
        { issuer: ISS, audience: AUD, expiresIn, issuedAt },
      );
      const p = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
      expect(p.iat).toBe(issuedAt);
      expect(p.exp).toBe(issuedAt + expiresIn);
    },
  );

  it.each([Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY, 1e300, 2 ** 53])(
    'signJwt: an invalid issuedAt (%s) is a KeyError without the value',
    async issuedAt => {
      const key = await keyFor('Ed25519');
      const run = signJwt(
        key,
        { sub: 'u1' },
        { issuer: ISS, audience: AUD, expiresIn: 60, issuedAt },
      );
      await expect(run).rejects.toBeInstanceOf(KeyError);
      await expect(run).rejects.toThrow(/^issuedAt must be a non-negative integer$/);
    },
  );

  it.each(['15m', '60', 0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53])(
    'signJwt: with issuedAt, expiresIn (%s) must be a positive safe integer of seconds',
    async expiresIn => {
      const key = await keyFor('Ed25519');
      const run = signJwt(
        key,
        { sub: 'u1' },
        { issuer: ISS, audience: AUD, expiresIn, issuedAt: 1_000_000_000 },
      );
      await expect(run).rejects.toThrow(
        new KeyError('expiresIn must be whole seconds when issuedAt is set'),
      );
    },
  );

  it.each([
    ...[0, -0, -1, -300, 0.4, Number.NaN, Number.NEGATIVE_INFINITY, Number.POSITIVE_INFINITY],
    ...['-5m', '- 5m', '5m ago', '5 minutes AGO', '0s', '0m', '+0.0h', '0.4s', '0.001m', '', 'soon'],
    ...['15 minuts', '5 sm', '1 monthly', '+5m from now', 1e16, 1e300, '99999999999999999999y'],
    ...[null, {}],
  ])('signJwt: refuses expiresIn %j, which gives no valid lifetime', async expiresIn => {
    const key = await keyFor('Ed25519');
    await expect(sign(key, { sub: 'u1' }, expiresIn as never)).rejects.toThrow(
      new KeyError('expiresIn must be a positive number of seconds or timespan'),
    );
  });

  it.each([
    [1, 1],
    [0.6, 1],
    ['1s', 1],
    ['0.5m', 30],
    ['+ 2 hours', 7200],
    ['3 Days from now', 259_200],
    ['1w', 604_800],
    ['1 yr', 31_557_600],
  ])('signJwt: still takes expiresIn %j', async (expiresIn, seconds) => {
    const key = await keyFor('Ed25519');
    const token = await sign(key, { sub: 'u1' }, expiresIn);
    const p = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    // jose reads the clock once for iat and once for exp.
    expect([seconds, seconds + 1]).toContain(p.exp - p.iat);
  });

  it.each([
    ...['s', 'sec', 'secs', 'second', 'seconds', 'm', 'min', 'mins', 'minute', 'minutes'],
    ...['h', 'hr', 'hrs', 'hour', 'hours', 'd', 'day', 'days', 'w', 'week', 'weeks'],
    ...['y', 'yr', 'yrs', 'year', 'years'],
  ])('signJwt: takes the unit %s', async unit => {
    const key = await keyFor('Ed25519');
    await expect(sign(key, { sub: 'u1' }, `2 ${unit}`)).resolves.toEqual(expect.any(String));
  });

  it('signJwt: refuses a key without privateKey', async () => {
    const key = await importKey({ publicKey: ed25519Pem().publicKey });
    await expect(sign(key)).rejects.toThrow(/private key/);
  });
});

describe('verifyJwt', () => {
  it.each(SIGNING_ALGORITHMS.filter(a => a !== 'ML-DSA-65' || mlDsaSupported()))(
    'verifyJwt: round-trips for %s',
    async alg => {
      const key = await keyFor(alg);
      const token = await sign(key);
      const payload = await verifyJwt(token, localKeyResolver([key]), opts(key));
      expect(payload.sub).toBe('u1');
      expect(payload.iss).toBe(ISS);
    },
  );

  it('verifyJwt: requires sub and exp', async () => {
    const key = await keyFor('Ed25519');
    const resolver = localKeyResolver([key]);
    const base = (jwt: SignJWT) => jwt.setIssuer(ISS).setAudience(AUD);
    const noSub = await rawToken(key, {}, jwt => base(jwt).setExpirationTime('1m'));
    const noExp = await rawToken(key, { sub: 'u1' }, base);
    await expect(verifyJwt(noSub, resolver, opts(key))).rejects.toBeInstanceOf(TokenError);
    await expect(verifyJwt(noExp, resolver, opts(key))).rejects.toBeInstanceOf(TokenError);
    const ok = await rawToken(key, { sub: 'u1' }, jwt => base(jwt).setExpirationTime('1m'));
    await expect(verifyJwt(ok, resolver, opts(key))).resolves.toBeDefined();
  });

  it.each([[''], [null], [0], [7], [true], [['admin']], [{ $ne: null }]])(
    'verifyJwt: rejects a sub of %j',
    async sub => {
      const key = await keyFor('Ed25519');
      const err = await verifyJwt(
        await withSub(key, sub),
        localKeyResolver([key]),
        opts(key),
      ).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(TokenError);
      // The same shape jose gives for a claim of the wrong type.
      expect((err as TokenError).cause).toEqual({
        name: 'JWTClaimValidationFailed',
        code: 'ERR_JWT_CLAIM_VALIDATION_FAILED',
        claim: 'sub',
        reason: 'invalid',
      });
    },
  );

  // JSON.parse reads 1e999 as Infinity: a token that never expires. JSON.stringify cannot write it.
  it('verifyJwt: rejects an exp that is not finite', async () => {
    const key = await keyFor('Ed25519');
    const signed = (exp: string) =>
      new CompactSign(Buffer.from(`{"sub":"u1","iss":"${ISS}","aud":"${AUD}","exp":${exp}}`))
        .setProtectedHeader({ alg: key.alg, kid: key.kid })
        .sign(key.privateKey!);
    const verify = async (exp: string) =>
      verifyJwt(await signed(exp), localKeyResolver([key]), opts(key));
    await expect(verify('9999999999')).resolves.toMatchObject({ sub: 'u1' });
    const err = await verify('1e999').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TokenError);
    expect((err as TokenError).cause).toEqual({
      name: 'JWTClaimValidationFailed',
      code: 'ERR_JWT_CLAIM_VALIDATION_FAILED',
      claim: 'exp',
      reason: 'invalid',
    });
  });

  it('verifyJwt: checks the type of sub after the signature, the claims and typ', async () => {
    const key = await keyFor('Ed25519');
    const other = await keyFor('Ed25519');
    const causeOf = async (token: string, options: VerifyOptions) => {
      const err = await verifyJwt(token, localKeyResolver([key]), options).catch((e: unknown) => e);
      return (err as TokenError).cause;
    };
    const token = await withSub(key, '');
    const forged = await withSub({ ...other, kid: key.kid }, '');
    expect(await causeOf(forged, opts(key))).toMatchObject({
      name: 'JWSSignatureVerificationFailed',
    });
    expect(await causeOf(token, opts(key, { issuer: 'other' }))).toMatchObject({ claim: 'iss' });
    expect(await causeOf(token, opts(key, { typ: { values: ['at+jwt'] } }))).toEqual({
      name: 'TypMismatch',
    });
  });

  it('verifyJwt: rejects wrong iss, wrong aud, expired, nbf in the future; clockToleranceSec widens the window', async () => {
    const key = await keyFor('Ed25519');
    const resolver = localKeyResolver([key]);
    const now = Math.floor(Date.now() / 1000);
    const good = (jwt: SignJWT) =>
      jwt
        .setIssuer(ISS)
        .setAudience(AUD)
        .setExpirationTime(now + 60);

    const wrongIss = await rawToken(key, { sub: 'u' }, jwt => good(jwt).setIssuer('other'));
    const wrongAud = await rawToken(key, { sub: 'u' }, jwt => good(jwt).setAudience('other'));
    const expired = await rawToken(key, { sub: 'u' }, jwt => good(jwt).setExpirationTime(now - 30));
    const future = await rawToken(key, { sub: 'u' }, jwt => good(jwt).setNotBefore(now + 30));

    for (const t of [wrongIss, wrongAud, expired, future]) {
      await expect(verifyJwt(t, resolver, opts(key))).rejects.toBeInstanceOf(TokenError);
    }
    const tolerant = opts(key, { clockToleranceSec: 60 });
    await expect(verifyJwt(expired, resolver, tolerant)).resolves.toBeDefined();
    await expect(verifyJwt(future, resolver, tolerant)).resolves.toBeDefined();
    await expect(verifyJwt(wrongIss, resolver, tolerant)).rejects.toBeInstanceOf(TokenError);
  });

  it('verifyJwt: TokenError has a generic message, name, and the sanitized cause', async () => {
    const key = await keyFor('Ed25519');
    const err = await verifyJwt('garbage', localKeyResolver([key]), opts(key)).catch(e => e);
    expect(err).toBeInstanceOf(TokenError);
    expect(err.name).toBe('TokenError');
    expect(err.message).toBe('Invalid token');
    expect(err.cause).toEqual(expect.objectContaining({ name: expect.any(String) }));
  });
});

describe('unknown token options', () => {
  // Not fresh literals, so TypeScript does not report the extra property either.
  it('verifyJwt refuses a mistyped `typ` instead of skipping the check', async () => {
    const key = await keyFor('Ed25519');
    const token = await signJwt(key, { sub: 'u1' }, { issuer: ISS, audience: AUD, expiresIn: 60 });
    const options = { ...opts(key), type: { values: ['at+jwt'] } };
    await expect(verifyJwt(token, localKeyResolver([key]), options)).rejects.toThrow(
      new KeyError('unknown option "type"'),
    );
  });

  it.each([[null], [undefined], ['x'], [[]]])('refuses options of %j', async options => {
    const key = await keyFor('Ed25519');
    const error = new KeyError('options must be an object');
    await expect(signJwt(key, { sub: 'u1' }, options as never)).rejects.toThrow(error);
    await expect(
      verifyJwt(await sign(key), localKeyResolver([key]), options as never),
    ).rejects.toThrow(error);
  });

  it('signJwt refuses a mistyped option', async () => {
    const key = await keyFor('Ed25519');
    const options = { issuer: ISS, audience: AUD, expiresIn: 60, jwtid: 'j1' };
    await expect(signJwt(key, { sub: 'u1' }, options)).rejects.toThrow(
      new KeyError('unknown option "jwtid"'),
    );
  });
});

describe('verifyJwt expected claims', () => {
  const ISSUER_ERROR = 'issuer must be a non-empty string';
  const AUDIENCE_ERROR = 'audience must be a non-empty string or a non-empty list of them';
  const NOT_STRINGS = [undefined, null, '', 0, true, {}];

  /** `expected` is untyped: these values reach the function from JavaScript or behind a cast. */
  const verifyWith = async (expected: Record<string, unknown>) => {
    const key = await keyFor('Ed25519');
    const options = { ...opts(key), ...expected } as VerifyOptions;
    return verifyJwt(await sign(key), localKeyResolver([key]), options);
  };

  // jose skips a check whose expected value is undefined: the token would pass for any API.
  it.each([...NOT_STRINGS, [ISS]].map(v => [v]))('refuses issuer %j', async issuer => {
    await expect(verifyWith({ issuer })).rejects.toThrow(new KeyError(ISSUER_ERROR));
  });

  const withHole = Object.assign([], { 1: AUD });
  it.each(
    [...NOT_STRINGS, [], [undefined], [AUD, ''], [AUD, undefined], withHole, [[AUD]]].map(v => [v]),
  )('refuses audience %j', async audience => {
    await expect(verifyWith({ audience })).rejects.toThrow(new KeyError(AUDIENCE_ERROR));
  });

  it('refuses options without issuer or audience', async () => {
    const key = await keyFor('Ed25519');
    const token = await sign(key);
    const resolver = localKeyResolver([key]);
    const bare = { algorithms: [key.alg] };
    await expect(
      verifyJwt(token, resolver, { ...bare, audience: AUD } as unknown as VerifyOptions),
    ).rejects.toThrow(new KeyError(ISSUER_ERROR));
    await expect(
      verifyJwt(token, resolver, { ...bare, issuer: ISS } as unknown as VerifyOptions),
    ).rejects.toThrow(new KeyError(AUDIENCE_ERROR));
  });

  it('accepts a token for any one audience of a list, and refuses one for none of them', async () => {
    await expect(verifyWith({ audience: ['other', AUD] })).resolves.toMatchObject({ aud: AUD });
    await expect(verifyWith({ audience: ['other', 'another'] })).rejects.toBeInstanceOf(TokenError);
  });

  it('matches a list against a token with several audiences', async () => {
    const key = await keyFor('Ed25519');
    const token = await rawToken(key, { sub: 'u1', aud: ['x', AUD] }, jwt =>
      jwt.setIssuer(ISS).setExpirationTime('60s'),
    );
    const verify = (audience: readonly string[]) =>
      verifyJwt(token, localKeyResolver([key]), opts(key, { audience }));
    await expect(verify(Object.freeze([AUD, 'y']))).resolves.toMatchObject({ sub: 'u1' });
    await expect(verify(['y'])).rejects.toBeInstanceOf(TokenError);
  });

  it('checks the values it validated, even if the list changes while the key is resolved', async () => {
    const key = await keyFor('Ed25519');
    const audience = ['other'];
    const resolver = async () => {
      audience.push(AUD);
      return key.publicKey;
    };
    await expect(
      verifyJwt(await sign(key), resolver, opts(key, { audience })),
    ).rejects.toBeInstanceOf(TokenError);
  });

  it.each(
    [undefined, null, 'Ed25519', {}, [], [undefined], ['HS256'], ['Ed25519', 'none']]
      .concat([Object.assign([], { 1: 'Ed25519' })])
      .map(v => [v]),
  )('refuses algorithms %j', async algorithms => {
    await expect(verifyWith({ algorithms })).rejects.toThrow(
      new KeyError('algorithms must be a non-empty list of allowed signing algorithms'),
    );
  });

  it.each([[[undefined]], [['at+jwt', 1]], [Object.assign([], { 1: 'JWT' })]])(
    'refuses typ values %j',
    async values => {
      await expect(verifyWith({ typ: { values, allowMissing: true } })).rejects.toThrow(
        new KeyError("typ must be a rule with a list of values, or 'any'"),
      );
    },
  );

  it('checks the typ rule it validated, even if it changes while the key is resolved', async () => {
    const key = await keyFor('Ed25519');
    const typ = { values: ['at+jwt'] };
    const resolver = async () => {
      typ.values.push('JWT');
      return key.publicKey;
    };
    await expect(verifyJwt(await sign(key), resolver, opts(key, { typ }))).rejects.toBeInstanceOf(
      TokenError,
    );
  });

  it.each([null, false, '', 'at+jwt', {}, { values: 'at+jwt' }])(
    'refuses a typ rule of %j instead of skipping the check',
    async typ => {
      await expect(verifyWith({ typ })).rejects.toThrow(
        new KeyError("typ must be a rule with a list of values, or 'any'"),
      );
    },
  );

  // jose reads a string as a timespan: '1y' would accept a token that expired months ago.
  it.each(['1y', '5', Number.NaN, Number.POSITIVE_INFINITY, -1, true])(
    'refuses clockToleranceSec %s',
    async clockToleranceSec => {
      const key = await keyFor('Ed25519');
      const now = Math.floor(Date.now() / 1000);
      const expired = await rawToken(key, { sub: 'u1' }, jwt =>
        jwt
          .setIssuer(ISS)
          .setAudience(AUD)
          .setExpirationTime(now - 86_400),
      );
      const options = { ...opts(key), clockToleranceSec } as VerifyOptions;
      await expect(verifyJwt(expired, localKeyResolver([key]), options)).rejects.toThrow(
        new KeyError('clockToleranceSec must be a non-negative number of seconds'),
      );
    },
  );
});

describe('verifyJwt error hygiene', () => {
  it.each(['expired', 'wrong-aud', 'wrong-iss', 'nbf'])(
    'verifyJwt: %s failure leaks no claims through TokenError.cause',
    async scenario => {
      const key = await keyFor('Ed25519');
      const now = Math.floor(Date.now() / 1000);
      const token = await rawToken(
        key,
        { sub: 'secret-subject-xyz', email: 'secret-mail-xyz' },
        jwt => {
          const j = jwt
            .setIssuer(scenario === 'wrong-iss' ? 'other' : ISS)
            .setAudience(scenario === 'wrong-aud' ? 'other' : AUD)
            .setExpirationTime(scenario === 'expired' ? now - 30 : now + 60);
          return scenario === 'nbf' ? j.setNotBefore(now + 30) : j;
        },
      );
      const err = await verifyJwt(token, localKeyResolver([key]), opts(key)).catch(e => e);
      expect(err).toBeInstanceOf(TokenError);
      expect(err.cause).not.toHaveProperty('payload');
      expect(err.cause).not.toHaveProperty('cause');
      const dump = inspect(err, { depth: 10 });
      expect(dump).not.toContain('secret-subject-xyz');
      expect(dump).not.toContain('secret-mail-xyz');
    },
  );
});

describe('verifyJwt algorithm confusion', () => {
  const claims = () => ({
    sub: 'u1',
    iss: ISS,
    aud: AUD,
    exp: Math.floor(Date.now() / 1000) + 60,
  });

  it('verifyJwt: rejects alg none', async () => {
    const key = await keyFor('RS256');
    const token = `${b64({ alg: 'none', kid: key.kid, typ: 'JWT' })}.${b64(claims())}.`;
    await expect(
      verifyJwt(token, localKeyResolver([key]), opts(key, { algorithms: SIGNING_ALGORITHMS })),
    ).rejects.toBeInstanceOf(TokenError);
  });

  it('verifyJwt: rejects HS256 signed with the RSA public PEM as secret', async () => {
    const { publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const key = await importKey({ publicKey });
    const head = b64({ alg: 'HS256', kid: key.kid, typ: 'JWT' });
    const body = b64(claims());
    const sig = createHmac('sha256', publicKey).update(`${head}.${body}`).digest('base64url');
    await expect(
      verifyJwt(
        `${head}.${body}.${sig}`,
        localKeyResolver([key]),
        opts(key, { algorithms: SIGNING_ALGORITHMS }),
      ),
    ).rejects.toBeInstanceOf(TokenError);
  });

  it("verifyJwt: rejects a header alg that differs from the resolved key's alg", async () => {
    const key = await keyFor('Ed25519');
    // Even with ES256 allowed, the Ed25519 kid must not be used for an ES256 header.
    const token = `${b64({ alg: 'ES256', kid: key.kid, typ: 'JWT' })}.${b64(claims())}.${Buffer.alloc(64).toString('base64url')}`;
    await expect(
      verifyJwt(token, localKeyResolver([key]), opts(key, { algorithms: ['Ed25519', 'ES256'] })),
    ).rejects.toBeInstanceOf(TokenError);
  });

  it('verifyJwt: rejects an alg outside options.algorithms', async () => {
    const key = await keyFor('ES256');
    const token = await sign(key);
    await expect(
      verifyJwt(token, localKeyResolver([key]), opts(key, { algorithms: ['Ed25519'] })),
    ).rejects.toBeInstanceOf(TokenError);
  });
});

describe('resolvers', () => {
  it('localKeyResolver: unknown kid -> TokenError', async () => {
    const key = await keyFor('Ed25519');
    await expect(localKeyResolver([key])({ alg: 'Ed25519', kid: 'nope' })).rejects.toBeInstanceOf(
      TokenError,
    );
  });

  it('localKeyResolver: no kid with a single key -> that key', async () => {
    const key = await keyFor('Ed25519');
    await expect(localKeyResolver([key])({ alg: 'Ed25519' })).resolves.toBe(key.publicKey);
  });

  it('localKeyResolver: no kid with several keys -> TokenError', async () => {
    const a = await keyFor('Ed25519');
    const b = await keyFor('ES256');
    await expect(localKeyResolver([a, b])({ alg: 'Ed25519' })).rejects.toBeInstanceOf(TokenError);
  });

  it('localKeyResolver: alg mismatch -> TokenError', async () => {
    const key = await keyFor('Ed25519');
    await expect(localKeyResolver([key])({ alg: 'ES256', kid: key.kid })).rejects.toBeInstanceOf(
      TokenError,
    );
    await expect(localKeyResolver([key])({ kid: key.kid })).rejects.toBeInstanceOf(TokenError);
  });

  it('a resolver that throws a plain Error yields KeysUnavailableError, not a TokenError', async () => {
    const key = await keyFor('Ed25519');
    const token = await sign(key);
    const resolver = async () => {
      throw new Error('store down: secret-detail');
    };
    const err = await verifyJwt(token, resolver, opts(key)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeysUnavailableError);
    expect(err).not.toBeInstanceOf(TokenError);
    expect(err).toMatchObject({
      name: 'KeysUnavailableError',
      message: 'Verification keys unavailable',
    });
    expect((err as Error).cause).toEqual({ name: 'KeyResolutionError' });
    expect(inspect(err, { depth: 6 })).not.toContain('secret-detail');
  });

  it.each<[string, () => Promise<ManagedKey[]>]>([
    ['rejects', () => Promise.reject(new Error('down'))],
    [
      'throws',
      () => {
        throw new Error('down');
      },
    ],
    ['rejects with a TokenError', () => Promise.reject(new TokenError())],
    ['returns no list', () => Promise.resolve(undefined as never)],
    ['returns an empty list', () => Promise.resolve([])],
  ])('a key store that %s yields KeysUnavailableError', async (_name, getVerificationKeys) => {
    const key = await keyFor('Ed25519');
    const token = await sign(key);
    const store = { getActiveSigningKey: () => Promise.resolve(key), getVerificationKeys };
    const err = await verifyJwt(token, keyStoreResolver(store), opts(key)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeysUnavailableError);
    expect((err as Error).cause).toEqual({ name: 'KeyResolutionError' });
  });

  it.each([
    [{ name: 'JwksUnavailable', reason: 'secret-detail' }, 'JwksUnavailable'],
    [{ name: 'secret-detail' }, 'KeyResolutionError'],
    [new Error('secret-detail'), 'KeyResolutionError'],
    [undefined, 'KeyResolutionError'],
  ])('a resolver KeysUnavailableError with cause %o is reported as %s only', async (cause, name) => {
    const key = await keyFor('Ed25519');
    const token = await sign(key);
    const resolver = async () => {
      throw new KeysUnavailableError({ cause });
    };
    const err = await verifyJwt(token, resolver, opts(key)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeysUnavailableError);
    expect((err as Error).cause).toEqual({ name });
    expect(inspect(err, { depth: 6 })).not.toContain('secret-detail');
  });

  it('a token that is bad without its key is a TokenError even when the keys are down', async () => {
    const key = await keyFor('Ed25519');
    let calls = 0;
    const resolver = async () => {
      calls += 1;
      throw new Error('down');
    };
    const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.e30.`;
    for (const token of ['a.b.c', '', none]) {
      await expect(verifyJwt(token, resolver, opts(key))).rejects.toBeInstanceOf(TokenError);
    }
    expect(calls).toBe(0);
  });

  it.each([[123], [null], [{ $ne: null }], [['k1']]])(
    'a non-string kid (%j) is a TokenError and never reaches the resolver',
    async kid => {
      const key = await keyFor('Ed25519');
      const token = await new SignJWT({ sub: 'u1' })
        .setProtectedHeader({ alg: key.alg, kid } as never)
        .sign(key.privateKey!);
      let calls = 0;
      const resolver = async (header: { kid?: string }) => {
        calls += 1;
        header.kid?.trim(); // what a resolver that trusts the type may do
        return key.publicKey;
      };
      await expect(verifyJwt(token, resolver, opts(key))).rejects.toBeInstanceOf(TokenError);
      expect(calls).toBe(0);
    },
  );

  it('a resolver TokenError keeps its own cause name', async () => {
    const key = await keyFor('Ed25519');
    const token = await sign(key);
    const resolver = async () => {
      throw new TokenError({ cause: { name: 'UnknownKid' } });
    };
    const err = await verifyJwt(token, resolver, opts(key)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TokenError);
    expect((err as TokenError).cause).toEqual({ name: 'UnknownKid' });
  });

  it('keyStoreResolver: sees keys added by MemoryKeyStore.rotate() without rebuilding', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
    const resolver = keyStoreResolver(store);
    const first = await store.getActiveSigningKey();
    await resolver({ alg: first.alg, kid: first.kid });
    const next = await store.rotate();
    await expect(resolver({ alg: next.alg, kid: next.kid })).resolves.toBe(next.publicKey);
    const token = await sign(await store.getActiveSigningKey());
    await expect(
      verifyJwt(token, resolver, { issuer: ISS, audience: AUD, algorithms: ['Ed25519'], typ: 'any' }),
    ).resolves.toBeDefined();
  });
});

describe('typ', () => {
  const typToken = async (key: ManagedKey, typ: unknown) => {
    const header: Record<string, unknown> = { alg: key.alg, kid: key.kid };
    if (typ !== undefined) header.typ = typ;
    return new SignJWT({ sub: 'u1' })
      .setProtectedHeader(header as { alg: string })
      .setIssuer(ISS)
      .setAudience(AUD)
      .setExpirationTime('60s')
      .sign(key.privateKey!);
  };
  const verifyTyp = (key: ManagedKey, token: string, typ: VerifyOptions['typ']) =>
    verifyJwt(token, localKeyResolver([key]), opts(key, { typ }));

  it('signJwt: typ and jwtId options set the header typ and the jti claim', async () => {
    const key = await keyFor('Ed25519');
    const token = await signJwt(
      key,
      { sub: 'u1' },
      { issuer: ISS, audience: AUD, expiresIn: 60, typ: 'at+jwt', jwtId: 'id-1' },
    );
    expect(decodeProtectedHeader(token).typ).toBe('at+jwt');
    const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    expect(payload.jti).toBe('id-1');
  });

  it('verifyJwt: typ rule accepts listed values case-insensitively and with application/ prefix', async () => {
    const key = await keyFor('Ed25519');
    for (const typ of ['at+jwt', 'AT+JWT', 'application/at+jwt']) {
      const out = await verifyTyp(key, await typToken(key, typ), { values: ['at+jwt'] });
      expect(out.sub).toBe('u1');
    }
  });

  it('verifyJwt: typ rule rejects other values, padding and a missing typ unless allowMissing', async () => {
    const key = await keyFor('Ed25519');
    for (const typ of ['JWT', 'at+jwt ', undefined]) {
      const err = await verifyTyp(key, await typToken(key, typ), { values: ['at+jwt'] }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(TokenError);
      expect((err as TokenError).cause).toEqual({ name: 'TypMismatch' });
    }
    const out = await verifyTyp(key, await typToken(key, undefined), {
      values: ['at+jwt'],
      allowMissing: true,
    });
    expect(out.sub).toBe('u1');
  });

  it('verifyJwt: a present non-string typ is a mismatch even with allowMissing', async () => {
    const key = await keyFor('Ed25519');
    for (const typ of [123, {}, null, ['at+jwt']]) {
      const err = await verifyTyp(key, await typToken(key, typ), {
        values: ['at+jwt', 'JWT'],
        allowMissing: true,
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(TokenError);
      expect((err as TokenError).cause).toEqual({ name: 'TypMismatch' });
    }
  });

  it('verifyJwt: a missing typ option is a KeyError, not a skipped check', async () => {
    const key = await keyFor('Ed25519');
    const token = await sign(key, { sub: 'u1', token_use: 'id' });
    const rest = { issuer: ISS, audience: AUD, algorithms: [key.alg] };
    for (const options of [rest, { ...rest, typ: undefined }, { ...rest, typ: 'ANY' }]) {
      await expect(verifyJwt(token, localKeyResolver([key]), options as VerifyOptions)).rejects.toThrow(
        new KeyError("typ must be a rule with a list of values, or 'any'"),
      );
    }
  });

  it('verifyJwt: typ is checked only after the signature', async () => {
    const key = await keyFor('Ed25519');
    const [h, p, sig] = (await typToken(key, 'JWT')).split('.');
    const bad = Buffer.from(sig, 'base64url');
    bad[0] ^= 0xff;
    const forged = [h, p, bad.toString('base64url')].join('.');
    const err = await verifyTyp(key, forged, { values: ['at+jwt'] }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TokenError);
    expect((err as TokenError).cause).not.toEqual({ name: 'TypMismatch' });
  });

  it("verifyJwt: typ 'any' skips the typ check", async () => {
    const key = await keyFor('Ed25519');
    const out = await verifyTyp(key, await typToken(key, 'whatever'), 'any');
    expect(out.sub).toBe('u1');
  });
});

describe('ML-DSA-65 tokens', () => {
  it.runIf(mlDsaSupported())('signs and verifies an ML-DSA-65 token', async () => {
    const key = await keyFor('ML-DSA-65');
    const token = await signJwt(
      key,
      { sub: 'u1' },
      {
        issuer: ISS,
        audience: AUD,
        expiresIn: 60,
        typ: 'at+jwt',
      },
    );
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ML-DSA-65', typ: 'at+jwt' });
    const payload = await verifyJwt(token, localKeyResolver([key]), opts(key));
    expect(payload.sub).toBe('u1');
  });

  it.runIf(mlDsaSupported())('rejects an ML-DSA-65 token against an Ed25519 key', async () => {
    const mlKey = await keyFor('ML-DSA-65');
    const edKey = await keyFor('Ed25519');
    const token = await sign(mlKey);
    // Same kid, Ed25519 key: the header alg must not select the verification algorithm.
    const forgedKey = { ...edKey, kid: mlKey.kid } as ManagedKey;
    await expect(
      verifyJwt(
        token,
        localKeyResolver([forgedKey]),
        opts(mlKey, { algorithms: SIGNING_ALGORITHMS }),
      ),
    ).rejects.toMatchObject({
      name: 'TokenError',
      // bind() throws a bare TokenError (no specific cause), not a jose or typ/key-resolution error.
      cause: { name: 'TokenError' },
    });
  });
});
