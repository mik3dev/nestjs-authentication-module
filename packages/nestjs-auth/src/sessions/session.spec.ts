import { describe, it, expect } from 'vitest';
import {
  accessTokenClaims,
  hashRefreshToken,
  newRefreshToken,
  REFRESH_TOKEN_PATTERN,
  RESERVED_CLAIMS,
  toSessionData,
} from './session';

const NOW = 1_700_000_000_123;

describe('toSessionData', () => {
  it('builds session data, defaulting authTimeSec to now in seconds', () => {
    expect(toSessionData('u1', { amr: ['pwd'] }, NOW)).toEqual({
      subject: 'u1',
      amr: ['pwd'],
      authTimeSec: Math.floor(NOW / 1000),
      claims: {},
    });
  });

  it.each([[''], [42], [undefined], [null]])('rejects subject %j', subject => {
    expect(() => toSessionData(subject as never, { amr: ['pwd'] }, NOW)).toThrow(
      new Error('invalid session subject'),
    );
  });

  // eslint-disable-next-line no-sparse-arrays
  it.each([[undefined], [[]], [['']], [['pwd', 1]], ['pwd'], [['pwd', , 'otp']]])('rejects amr %j', amr => {
    expect(() => toSessionData('u1', { amr } as never, NOW)).toThrow(new Error('invalid amr'));
  });

  it('rejects missing options as invalid amr', () => {
    expect(() => toSessionData('u1', undefined as never, NOW)).toThrow(new Error('invalid amr'));
  });

  it('names a mistyped option instead of dropping it', () => {
    const login = { amr: ['pwd'], role: ['admin'] };
    expect(() => toSessionData('u1', login, NOW)).toThrow(
      new Error('unknown session option "role"'),
    );
  });

  it.each([[-1], [1.5], ['1'], [Number.MAX_SAFE_INTEGER + 1], [Number.NaN]])(
    'rejects authTimeSec %j',
    authTimeSec => {
      expect(() => toSessionData('u1', { amr: ['pwd'], authTimeSec } as never, NOW)).toThrow(
        new Error('invalid authTimeSec'),
      );
    },
  );

  it('keeps a valid authTimeSec, 0 included', () => {
    expect(toSessionData('u1', { amr: ['pwd'], authTimeSec: 0 }, NOW).authTimeSec).toBe(0);
    expect(toSessionData('u1', { amr: ['pwd'], authTimeSec: 1234 }, NOW).authTimeSec).toBe(1234);
  });

  it.each([[''], [[]], [['']], [['a b']], [['read', 2]], [42]])('rejects scope %j', scope => {
    expect(() => toSessionData('u1', { amr: ['pwd'], scope } as never, NOW)).toThrow(
      new Error('invalid scope'),
    );
  });

  it('scope array is joined with spaces', () => {
    expect(toSessionData('u1', { amr: ['pwd'], scope: ['read', 'write'] }, NOW).scope).toBe(
      'read write',
    );
    expect(toSessionData('u1', { amr: ['pwd'], scope: 'read write' }, NOW).scope).toBe(
      'read write',
    );
  });

  // eslint-disable-next-line no-sparse-arrays
  it.each([['admin'], [['']], [['admin', 1]], [{}], [['admin', , 'b']]])('rejects roles %j', roles => {
    expect(() => toSessionData('u1', { amr: ['pwd'], roles } as never, NOW)).toThrow(
      new Error('invalid roles'),
    );
  });

  it.each([[[]], ['x'], [null], [new Date()], [new Map()]])('rejects claims %j', claims => {
    expect(() => toSessionData('u1', { amr: ['pwd'], claims } as never, NOW)).toThrow(
      new Error('invalid claims'),
    );
  });

  class Point {
    x = 1;
  }
  const nest = (levels: number): Record<string, unknown> => {
    let value: Record<string, unknown> = {};
    for (let i = 1; i < levels; i++) value = { a: value };
    return value;
  };

  it.each([
    ['a BigInt', 1n],
    ['a function', () => 1],
    ['a symbol', Symbol('s')],
    ['undefined', undefined],
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['-Infinity', Number.NEGATIVE_INFINITY],
    ['a Date', new Date(0)],
    ['a class instance', new Point()],
    ['a Map', new Map()],
    ['a nested BigInt', { a: { b: 1n } }],
    ['a function in an array', [() => 1]],
    ['undefined in an array', [1, undefined]],
    ['a Date in a nested array', { a: [[new Date(0)]] }],
  ])('rejects a claim value that is %s', (_, value) => {
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: { v: value } }, NOW)).toThrow(
      new Error('invalid claims'),
    );
  });

  it('rejects claims nested deeper than 32 levels, and a cycle', () => {
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: nest(32) }, NOW)).not.toThrow();
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: nest(33) }, NOW)).toThrow(
      new Error('invalid claims'),
    );
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: cyclic }, NOW)).toThrow(
      new Error('invalid claims'),
    );
  });

  it('rejects claims over 4 KiB serialized (UTF-8), accepts exactly 4 KiB', () => {
    const fits = { v: 'x'.repeat(4096 - '{"v":""}'.length) };
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: fits }, NOW)).not.toThrow();
    const wide = { v: Array.from({ length: 1500 }, (_, i) => i) };
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: wide }, NOW)).toThrow(
      new Error('invalid claims'),
    );
    const multibyte = { v: 'é'.repeat(2050) }; // 4108 bytes as UTF-8, 2058 chars
    expect(() => toSessionData('u1', { amr: ['pwd'], claims: multibyte }, NOW)).toThrow(
      new Error('invalid claims'),
    );
  });

  it('accepts JSON values: nested plain objects, arrays, null, strings, finite numbers, booleans', () => {
    const claims = {
      org: { id: 'o1', tags: ['a', { deep: null }], nullProto: Object.create(null) as object },
      n: -1.5,
      ok: true,
      none: null,
      list: [1, 'two', false, null, []],
    };
    expect(toSessionData('u1', { amr: ['pwd'], claims }, NOW).claims).toEqual(claims);
  });

  it('copies arrays, so later caller mutation does not leak into the session', () => {
    const amr = ['pwd'];
    const roles = ['admin'];
    const data = toSessionData('u1', { amr, roles }, NOW);
    amr.push('otp');
    roles.push('root');
    expect(data.amr).toEqual(['pwd']);
    expect(data.roles).toEqual(['admin']);
  });

  it('a __proto__ claim is stripped and Object.prototype is untouched', () => {
    const claims = JSON.parse(
      '{"__proto__": {"polluted": true}, "tenant": "t1", "constructor": "c"}',
    ) as Record<string, unknown>;
    const data = toSessionData('u1', { amr: ['pwd'], claims }, NOW);
    expect(data.claims).toEqual({ tenant: 't1', constructor: 'c' });
    expect(Object.hasOwn(data.claims, '__proto__')).toBe(false);
    expect(Object.getPrototypeOf(data.claims)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('accepts a null-prototype claims object', () => {
    const claims = Object.assign(Object.create(null) as object, { tenant: 't1' });
    expect(toSessionData('u1', { amr: ['pwd'], claims }, NOW).claims).toEqual({ tenant: 't1' });
  });

  it('reserves the claims the service sets and the names kept for later', () => {
    expect([...RESERVED_CLAIMS.keys()].sort()).toEqual(
      [
        'iss',
        'aud',
        'sub',
        'exp',
        'iat',
        'nbf',
        'jti',
        'amr',
        'auth_time',
        'scope',
        'roles',
        'token_use',
        'sid',
        'client_id',
        'cnf',
      ].sort(),
    );
  });
});

describe('accessTokenClaims', () => {
  const session = (claims: unknown) =>
    ({ subject: 'u1', amr: ['pwd'], authTimeSec: 1, claims }) as never;

  it('accepts a class-instance claims object from a store, still filtering reserved names', () => {
    class Row {
      tenant = 't1';
      iss = 'evil';
    }
    expect(accessTokenClaims(session(new Row()))).toEqual({
      tenant: 't1',
      sub: 'u1',
      amr: ['pwd'],
      auth_time: 1,
    });
  });

  it('drops every reserved name a stored session may still carry, without an error', () => {
    const stored: Record<string, unknown> = { tenant: 't1' };
    for (const name of RESERVED_CLAIMS.keys()) stored[name] = 'evil';
    const claims = JSON.parse(JSON.stringify(accessTokenClaims(session(stored)))) as object;
    expect(claims).toEqual({ tenant: 't1', sub: 'u1', amr: ['pwd'], auth_time: 1 });
  });

  it('treats missing or null claims as none and rejects non-object claims', () => {
    for (const claims of [undefined, null]) {
      expect(accessTokenClaims(session(claims))).toEqual({
        sub: 'u1',
        amr: ['pwd'],
        auth_time: 1,
      });
    }
    for (const claims of ['x', 42]) {
      expect(() => accessTokenClaims(session(claims))).toThrow(new Error('invalid claims'));
    }
  });
});

describe('refresh tokens', () => {
  it('newRefreshToken is 32 random bytes in base64url', () => {
    const a = newRefreshToken();
    expect(a).toMatch(REFRESH_TOKEN_PATTERN);
    expect(Buffer.from(a, 'base64url')).toHaveLength(32);
    expect(newRefreshToken()).not.toBe(a);
  });

  it('hashRefreshToken is 64 hex chars and deterministic', () => {
    const token = newRefreshToken();
    expect(hashRefreshToken(token)).toMatch(/^[0-9a-f]{64}$/);
    expect(hashRefreshToken(token)).toBe(hashRefreshToken(token));
    expect(hashRefreshToken(newRefreshToken())).not.toBe(hashRefreshToken(token));
  });
});
