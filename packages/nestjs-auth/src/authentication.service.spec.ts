import { describe, it, expect } from 'vitest';
import { JwtService } from '@nestjs/jwt';
import { AuthenticationService } from './authentication.service';
import { serverOptions } from './__fixtures__/keys';

const jwt = new JwtService({ publicKey: serverOptions.publicKey });
const service = new AuthenticationService(
  new JwtService({ privateKey: serverOptions.privateKey }),
  serverOptions,
);
const decode = (token: string) =>
  jwt.verify<Record<string, unknown>>(token, {
    algorithms: ['RS256'],
    publicKey: serverOptions.publicKey,
  });

describe('AuthenticationService', () => {
  it('signs an access token with iss, aud, exp and token_use=access', async () => {
    const claims = decode(await service.signAccessToken({ sub: 'u1', role: 'admin' }));
    expect(claims).toMatchObject({
      sub: 'u1',
      role: 'admin',
      iss: 'test-issuer',
      aud: 'test-audience',
      token_use: 'access',
    });
    expect((claims.exp as number) - (claims.iat as number)).toBe(15 * 60);
  });

  it('signs a refresh token with its own lifetime and token_use=refresh', async () => {
    const claims = decode(await service.signRefreshToken({ sub: 'u1' }));
    expect(claims.token_use).toBe('refresh');
    expect((claims.exp as number) - (claims.iat as number)).toBe(7 * 24 * 3600);
  });

  it('ignores caller-supplied registered claims and token_use', async () => {
    const claims = decode(
      await service.signAccessToken({
        sub: 'u1',
        exp: 9999999999,
        iat: 1,
        nbf: 1,
        iss: 'evil',
        aud: 'other',
        token_use: 'refresh',
      }),
    );
    expect(claims).toMatchObject({ iss: 'test-issuer', aud: 'test-audience', token_use: 'access' });
    expect(claims.exp).not.toBe(9999999999);
    expect(claims.nbf).toBeUndefined();
  });
});
