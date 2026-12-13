import { beforeEach, describe, it, expect } from 'vitest';
import {
  keyStoreResolver,
  MemoryKeyStore,
  SIGNING_ALGORITHMS,
  verifyJwt,
} from '@mik3dev/auth-crypto';
import { AuthenticationService } from './authentication.service';
import type { AuthModuleOptions } from './interfaces';

const options: AuthModuleOptions = {
  issuer: 'test-issuer',
  audience: 'test-audience',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
};

const header = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()) as Record<string, unknown>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

let store: MemoryKeyStore;
let service: AuthenticationService;
const verify = (token: string) =>
  verifyJwt(token, keyStoreResolver(store), {
    issuer: 'test-issuer',
    audience: 'test-audience',
    algorithms: SIGNING_ALGORITHMS,
  });

beforeEach(async () => {
  store = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
  service = new AuthenticationService(store, { ...options, keyStore: store });
});

describe('AuthenticationService', () => {
  it('signs with the active key: header kid equals store active kid, alg Ed25519', async () => {
    const token = await service.signAccessToken({ sub: 'u1' });
    const active = await store.getActiveSigningKey();
    expect(header(token)).toMatchObject({ alg: 'Ed25519', kid: active.kid });
  });

  it('signs an access token with typ at+jwt, iss, aud, exp and a uuid jti', async () => {
    const token = await service.signAccessToken({ sub: 'u1', role: 'admin' });
    expect(header(token).typ).toBe('at+jwt');
    const claims = await verify(token);
    expect(claims).toMatchObject({
      sub: 'u1',
      role: 'admin',
      iss: 'test-issuer',
      aud: 'test-audience',
    });
    expect(claims).not.toHaveProperty('token_use');
    expect(claims.jti).toMatch(UUID);
    expect((claims.exp as number) - (claims.iat as number)).toBe(15 * 60);
  });

  it('gives every access token its own jti', async () => {
    const a = await verify(await service.signAccessToken({ sub: 'u1' }));
    const b = await verify(await service.signAccessToken({ sub: 'u1' }));
    expect(a.jti).not.toBe(b.jti);
  });

  it('signs a refresh token with typ refresh+jwt and its own lifetime', async () => {
    const token = await service.signRefreshToken({ sub: 'u1' });
    expect(header(token).typ).toBe('refresh+jwt');
    const claims = await verify(token);
    expect(claims).not.toHaveProperty('token_use');
    expect((claims.exp as number) - (claims.iat as number)).toBe(7 * 24 * 3600);
  });

  it('strips iss/aud/exp/iat/nbf/jti/token_use from the caller payload', async () => {
    const claims = await verify(
      await service.signAccessToken({
        sub: 'u1',
        exp: 9999999999,
        iat: 1,
        nbf: 1,
        iss: 'evil',
        aud: 'other',
        jti: 'caller-jti',
        token_use: 'refresh',
      }),
    );
    expect(claims).toMatchObject({ iss: 'test-issuer', aud: 'test-audience' });
    expect(claims.exp).not.toBe(9999999999);
    expect(claims.iat).not.toBe(1);
    expect(claims.nbf).toBeUndefined();
    expect(claims.jti).toMatch(UUID);
    expect(claims).not.toHaveProperty('token_use');
  });

  it.each([
    ['missing', {}],
    ['empty', { sub: '' }],
    ['not a string', { sub: 42 }],
  ])('rejects a payload without sub (%s)', async (_, payload) => {
    await expect(service.signAccessToken(payload as never)).rejects.toThrow(
      'payload.sub must be a non-empty string',
    );
    await expect(service.signRefreshToken(payload as never)).rejects.toThrow(
      'payload.sub must be a non-empty string',
    );
  });

  it('after rotate(), new tokens carry the new kid', async () => {
    const before = header(await service.signAccessToken({ sub: 'u1' })).kid;
    const promoted = await store.rotate();
    const after = header(await service.signAccessToken({ sub: 'u1' })).kid;
    expect(after).toBe(promoted.kid);
    expect(after).not.toBe(before);
  });
});
