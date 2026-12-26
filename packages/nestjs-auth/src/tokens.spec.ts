import { describe, expect, it } from 'vitest';
import type { AuthenticationService } from './authentication.service';
import type { AuthClientModuleOptions, AuthModuleOptions, JwtPayload } from './interfaces';
import * as tokens from './tokens';

describe('DI tokens', () => {
  it('are all Symbols (internal: none is exported from the package)', () => {
    const entries = Object.entries(tokens);
    expect(entries.length).toBeGreaterThan(0);
    for (const [name, value] of entries) expect([name, typeof value]).toEqual([name, 'symbol']);
  });
});

describe('validateUser type', () => {
  it('accepts object, boolean, null, undefined (sync or async) and rejects other results', () => {
    const ok: NonNullable<AuthModuleOptions['validateUser']>[] = [
      () => ({ id: 1 }),
      () => true,
      () => null,
      () => undefined,
      () => Promise.resolve(false),
    ];
    // @ts-expect-error a number is not a valid validateUser result
    const bad: AuthClientModuleOptions['validateUser'] = () => 42;
    expect([ok.length, typeof bad]).toEqual([5, 'function']);
  });
});

describe('JwtPayload type', () => {
  it('has the claims every verified token carries, and keeps the optional ones optional', () => {
    const payload: JwtPayload = { sub: 'u1', exp: 1 };
    const claims: [string, number] = [payload.sub, payload.exp];
    // @ts-expect-error generic mode accepts tokens without a jti
    const jti: string = payload.jti;
    // @ts-expect-error a verified payload always has exp
    const noExp: JwtPayload = { sub: 'u1' };
    expect([claims, jti, noExp]).toEqual([['u1', 1], undefined, { sub: 'u1' }]);
  });

  it('is not needed whole to revoke a token: jti and exp are enough', () => {
    const target: Parameters<AuthenticationService['revokeAccessToken']>[0] = { jti: 'x', exp: 1 };
    expect(target).toEqual({ jti: 'x', exp: 1 });
  });
});
