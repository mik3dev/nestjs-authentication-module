import { describe, expect, it } from 'vitest';

import {
  fromBearerHeader,
  fromCookie,
  fromSocketIoHandshake,
  isCookieExtractor,
  type CookieExtractor,
  type CookieExtractorOptions,
} from './extractors';

import { CsrfGuard } from '../guards/csrf.guard';

const req = (cookie: unknown) => ({ headers: { cookie } });

/** The settings on the function: not in its public type, so narrowed the way the guard does it. */
function settings(name: string, options?: CookieExtractorOptions): CookieExtractor['cookie'] {
  const extractor = fromCookie(name, options);
  if (!isCookieExtractor(extractor)) throw new Error('no cookie settings');
  return extractor.cookie;
}

describe('fromCookie', () => {
  it('rejects an unknown option instead of ignoring it', () => {
    const typo = { allowedOrigin: ['https://app.example'] };
    expect(() => fromCookie('at', typo as CookieExtractorOptions)).toThrow(
      'unknown cookie option "allowedOrigin"',
    );
  });

  it('reads the named cookie', () => {
    expect(fromCookie('at')(req('a=1; at=abc.def.ghi'))).toBe('abc.def.ghi');
  });

  it('rejects duplicates, bad charset, array header', () => {
    const extract = fromCookie('at');
    expect(extract(req('at=x; at=y'))).toBeUndefined();
    expect(extract(req('at=bad token'))).toBeUndefined();
    expect(extract(req(['at=x']))).toBeUndefined();
    expect(extract(req('at='))).toBeUndefined();
    expect(extract(req('xat=x'))).toBeUndefined();
  });

  it('ignores inherited headers and request.cookies', () => {
    const extract = fromCookie('at');
    const headers = Object.create({ cookie: 'at=x' }) as object;
    expect(extract({ headers })).toBeUndefined();
    expect(extract({ cookies: { at: 'x' }, headers: {} })).toBeUndefined();
    expect(extract(undefined)).toBeUndefined();
  });

  it('validates the cookie name', () => {
    expect(() => fromCookie('bad name')).toThrow('invalid cookie name');
    expect(() => fromCookie('')).toThrow('invalid cookie name');
  });

  it('validates allowed origins', () => {
    for (const o of ['https://a.test/', 'https://a.test/x', '*', 'ftp://a.test', 'https://*.a.test']) {
      expect(() => fromCookie('at', { allowedOrigins: [o] })).toThrow('invalid allowed origin');
    }
    expect(() => fromCookie('at', { allowedOrigins: ['https://a.test:8443'] })).not.toThrow();
  });

  it('carries a frozen cookie marker', () => {
    const origins = ['https://a.test'];
    const cookie = settings('at', { allowedOrigins: origins });
    expect(cookie).toEqual({ csrf: true, allowedOrigins: ['https://a.test'] });
    expect(Object.isFrozen(cookie)).toBe(true);
    expect(Object.isFrozen(cookie.allowedOrigins)).toBe(true);
    origins.push('https://b.test');
    expect(cookie.allowedOrigins).toEqual(['https://a.test']);
    expect(settings('at', { csrf: false }).csrf).toBe(false);
    expect(settings('at').allowedOrigins).toEqual([]);
  });
});

describe('fromCookie and CsrfGuard options', () => {
  const origin = 'https://a.test';
  const create = [
    ['fromCookie', 'invalid cookie options', (o: unknown) => fromCookie('at', o as never)],
    ['CsrfGuard', 'invalid CSRF options', (o: unknown) => new CsrfGuard(o as never)],
  ] as const;

  it.each(create)('%s refuses options that are not an object', (_, message, make) => {
    for (const options of [[origin], [], origin, 5, true, null]) {
      expect(() => make(options)).toThrow(message);
    }
  });

  it.each(create)('%s refuses allowedOrigins that is not a complete list', (_, __, make) => {
    const sparse = [origin];
    sparse[2] = origin;
    for (const allowedOrigins of [sparse, new Array(1), origin, { 0: origin, length: 1 }, null]) {
      expect(() => make({ allowedOrigins })).toThrow('invalid allowed origin');
    }
  });

  it.each(create)('%s accepts a class instance and a missing list', (_, __, make) => {
    class Config {
      allowedOrigins = [origin];
      other = 1;
    }
    expect(() => make(new Config())).not.toThrow();
    expect(() => make({ allowedOrigins: undefined })).not.toThrow();
    expect(() => make(undefined)).not.toThrow();
  });

  it('never come from a prototype', () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.allowedOrigins = ['https://evil.test'];
    proto.csrf = false;
    try {
      expect(settings('at')).toEqual({ csrf: true, allowedOrigins: [] });
      expect(new CsrfGuard()).toEqual({ rule: { csrf: true, allowedOrigins: [] } });
    } finally {
      delete proto.allowedOrigins;
      delete proto.csrf;
    }
  });
});

describe('isCookieExtractor', () => {
  it('detects the marker', () => {
    expect(isCookieExtractor(fromCookie('at'))).toBe(true);
    expect(isCookieExtractor(fromBearerHeader)).toBe(false);
  });

  it('keeps the settings out of the public type, but on the function itself', () => {
    const extractor = fromCookie('at', { allowedOrigins: ['https://app.test'] });
    // @ts-expect-error -- internal: not part of `TokenExtractor`
    const { cookie } = extractor;
    // A plain property, so that another copy of the module (ESM next to CJS) still finds it.
    expect(cookie).toEqual({ csrf: true, allowedOrigins: ['https://app.test'] });
  });
});

describe('fromSocketIoHandshake', () => {
  it('reads auth.token', () => {
    expect(fromSocketIoHandshake({ auth: { token: 'abc' }, headers: {} })).toBe('abc');
  });

  it('falls back to the bearer header', () => {
    expect(
      fromSocketIoHandshake({ auth: {}, headers: { authorization: 'Bearer xyz' } }),
    ).toBe('xyz');
  });

  it('rejects a bad auth.token without falling back to a token', () => {
    expect(fromSocketIoHandshake({ auth: { token: 'a b' }, headers: {} })).toBeUndefined();
    expect(fromSocketIoHandshake({ auth: { token: 5 }, headers: {} })).toBeUndefined();
    expect(fromSocketIoHandshake(null)).toBeUndefined();
  });

  it('ignores inherited auth', () => {
    const auth = Object.create({ token: 'abc' }) as object;
    expect(fromSocketIoHandshake({ auth, headers: {} })).toBeUndefined();
  });
});

describe('extractorSet', () => {
  it('copies the configured array: later mutation does not change it', async () => {
    const { extractorSet } = await import('./token-verifier');
    const configured = [fromBearerHeader];
    const set = extractorSet(configured);
    configured.push(() => 'injected');
    configured[0] = () => 'swapped';
    expect(set.http).toEqual([fromBearerHeader]);
    expect(set.ws).toEqual([fromBearerHeader]);
    expect(Object.isFrozen(set.http)).toBe(true);
  });
});
