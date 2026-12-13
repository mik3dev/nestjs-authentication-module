import { describe, it, expect } from 'vitest';
import { JwtService } from '@nestjs/jwt';
import { JwtStrategy } from './jwt.strategy';
import { RefreshStrategy } from './refresh.strategy';
import { JwtClientStrategy } from './jwt-client.strategy';
import { rsaPair, serverOptions, clientOptions } from '../__fixtures__/keys';
import { bearer, rejected, runStrategy } from '../__fixtures__/passport';

type SignOpts = {
  expiresIn?: string | null;
  issuer?: string;
  audience?: string;
  privateKey?: string;
};
const access = { token_use: 'access' };
const refresh = { token_use: 'refresh' };

/** Signs a test token; `expiresIn: null` omits `exp`. */
function sign(payload: object, opts: SignOpts = {}): Promise<string> {
  const jwt = new JwtService({ privateKey: opts.privateKey ?? serverOptions.privateKey });
  return jwt.signAsync(payload, {
    algorithm: 'RS256',
    issuer: opts.issuer ?? 'test-issuer',
    audience: opts.audience ?? 'test-audience',
    ...(opts.expiresIn === null ? {} : { expiresIn: (opts.expiresIn ?? '5m') as '5m' }),
  });
}

const accessCases = [
  ['JwtStrategy', () => new JwtStrategy(serverOptions)],
  ['JwtClientStrategy', () => new JwtClientStrategy(clientOptions)],
] as const;

describe.each(accessCases)('%s', (_, create) => {
  const strategy = create();
  const check = async (token: string) => runStrategy(strategy, bearer(token));

  it('accepts a valid token and exposes the payload as user', async () => {
    const outcome = await check(await sign({ ...access, sub: 'u1', role: 'admin' }));
    expect(outcome).toEqual({ user: expect.objectContaining({ sub: 'u1', role: 'admin' }) });
  });

  it('rejects a token without sub', async () => {
    expect(rejected(await check(await sign({ ...access, role: 'admin' })))).toBe(true);
  });

  it('rejects a token without exp', async () => {
    expect(rejected(await check(await sign({ ...access, sub: 'u1' }, { expiresIn: null })))).toBe(
      true,
    );
  });

  it('rejects a refresh token used as access token', async () => {
    expect(rejected(await check(await sign({ ...refresh, sub: 'u1' })))).toBe(true);
  });

  it.each([
    ['issuer', { issuer: 'evil' }],
    ['audience', { audience: 'other-api' }],
  ])('rejects a token with the wrong %s', async (__, opts) => {
    expect(rejected(await check(await sign({ ...access, sub: 'u1' }, opts)))).toBe(true);
  });

  it('rejects a token signed by another key', async () => {
    const token = await sign({ ...access, sub: 'u1' }, { privateKey: rsaPair().privateKey });
    expect(rejected(await check(token))).toBe(true);
  });

  it('rejects a request without token', async () => {
    expect(rejected(await runStrategy(strategy, { headers: {} }))).toBe(true);
  });
});

describe('RefreshStrategy', () => {
  const strategy = new RefreshStrategy(serverOptions);
  const check = (token: string) =>
    runStrategy(strategy, { headers: {}, body: { refresh_token: token } });

  it('reads the token from the refresh_token body field', async () => {
    expect(await check(await sign({ ...refresh, sub: 'u1' }))).toEqual({
      user: expect.objectContaining({ sub: 'u1' }),
    });
  });

  it('rejects a token without exp', async () => {
    expect(rejected(await check(await sign({ ...refresh, sub: 'u1' }, { expiresIn: null })))).toBe(
      true,
    );
  });

  it.each([
    ['an access token', access],
    ['a token without token_use', {}],
  ])('rejects %s', async (_, use) => {
    expect(rejected(await check(await sign({ ...use, sub: 'u1' })))).toBe(true);
  });
});

describe('token_use rules', () => {
  it('JwtStrategy (own issuer) requires token_use=access', async () => {
    const outcome = await runStrategy(
      new JwtStrategy(serverOptions),
      bearer(await sign({ sub: 'u1' })),
    );
    expect(rejected(outcome)).toBe(true);
  });

  it('JwtClientStrategy rejects tokens without token_use by default (0.x refresh tokens)', async () => {
    const outcome = await runStrategy(
      new JwtClientStrategy(clientOptions),
      bearer(await sign({ sub: 'u1' })),
    );
    expect(rejected(outcome)).toBe(true);
  });

  it('JwtClientStrategy accepts tokens without token_use when allowMissingTokenUse is set', async () => {
    const strategy = new JwtClientStrategy({ ...clientOptions, allowMissingTokenUse: true });
    expect(await runStrategy(strategy, bearer(await sign({ sub: 'u1' })))).toEqual({
      user: expect.objectContaining({ sub: 'u1' }),
    });
    expect(
      rejected(await runStrategy(strategy, bearer(await sign({ ...refresh, sub: 'u1' })))),
    ).toBe(true);
  });
});

describe('constructors validate options', () => {
  it('JwtClientStrategy requires publicKey or jwksUrl', () => {
    expect(() => new JwtClientStrategy({ issuer: 'i', audience: 'a' })).toThrow(
      /publicKey or jwksUrl/,
    );
  });

  it('JwtStrategy rejects empty audience', () => {
    expect(() => new JwtStrategy({ ...serverOptions, audience: '' })).toThrow('audience');
  });

  it('JwtClientStrategy accepts an https jwksUrl', () => {
    const jwksUrl = 'https://auth.example.com/.well-known/jwks.json';
    expect(() => new JwtClientStrategy({ jwksUrl, issuer: 'i', audience: 'a' })).not.toThrow();
  });
});
