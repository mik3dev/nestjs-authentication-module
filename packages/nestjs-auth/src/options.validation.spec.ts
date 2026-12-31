import { describe, it, expect, vi } from 'vitest';
import { AuthenticationClientModule } from './authentication-client.module';
import { AuthenticationModule } from './authentication.module';
import {
  assertAuthClientModuleAsyncOptions,
  assertAuthClientModuleOptions,
  assertAuthModuleAsyncOptions,
  assertAuthModuleOptions,
} from './options.validation';

// Shape checks only: key contents are imported (and rejected) at boot by auth-crypto.
const key = { privateKey: 'pem placeholder, parsed later by importKey' };
const store = {
  getActiveSigningKey: (): Promise<never> => Promise.reject(new Error('unused')),
  getVerificationKeys: (): Promise<never[]> => Promise.resolve([]),
};

const server = {
  keys: [key],
  issuer: 'auth-service',
  audience: 'orders-api',
  accessTokenExpiresIn: '15m',
  refreshTokenExpiresIn: '7d',
};

const client = {
  keys: [{ publicKey: 'pem placeholder' }],
  issuer: 'auth-service',
  audience: 'orders-api',
};
const jwksUrl = 'https://auth.example.com/.well-known/jwks.json';

describe('assertAuthModuleOptions', () => {
  it('accepts keys', () => {
    expect(() => assertAuthModuleOptions(server)).not.toThrow();
  });

  it('accepts a keyStore', () => {
    expect(() =>
      assertAuthModuleOptions({ ...server, keys: undefined, keyStore: store }),
    ).not.toThrow();
  });

  it('issuer: requires exactly one of keys or keyStore', () => {
    expect(() => assertAuthModuleOptions({ ...server, keys: undefined })).toThrow(
      /exactly one of keys or keyStore/,
    );
    expect(() => assertAuthModuleOptions({ ...server, keyStore: store })).toThrow(
      /exactly one of keys or keyStore/,
    );
  });

  // eslint-disable-next-line no-sparse-arrays
  it.each([[[]], ['pem'], [{}], [[null]], [['pem']], [[, { privateKey: 'pem' }]]])(
    'issuer: keys must be a non-empty array of key objects (%j)',
    keys => {
      expect(() => assertAuthModuleOptions({ ...server, keys })).toThrow('keys');
    },
  );

  it.each([
    ['null', null],
    ['an object without methods', {}],
    ['a store without getVerificationKeys', { getActiveSigningKey: (): undefined => undefined }],
    ['a store with a non-function member', { ...store, getVerificationKeys: 'x' }],
  ])('issuer: keyStore must expose getActiveSigningKey and getVerificationKeys (%s)', (_, s) => {
    expect(() => assertAuthModuleOptions({ ...server, keys: undefined, keyStore: s })).toThrow(
      'keyStore',
    );
  });

  it.each(['900', '-1h', '500ms', '15 parsecs', '0s', '0.5s', '15  m', ' 15m', '15m '])(
    'rejects expiresIn %j (not a positive timespan jose parses)',
    value => {
      expect(() => assertAuthModuleOptions({ ...server, accessTokenExpiresIn: value })).toThrow(
        'accessTokenExpiresIn',
      );
    },
  );

  it('expiresIn: rejects "15  m" (double space), which jose does not parse', () => {
    expect(() => assertAuthModuleOptions({ ...server, refreshTokenExpiresIn: '15  m' })).toThrow(
      'refreshTokenExpiresIn',
    );
  });

  it.each(['15m', '7d', '1 hour', '30s', '1.5h', '2 Days'])('accepts expiresIn %j', value => {
    expect(() => assertAuthModuleOptions({ ...server, accessTokenExpiresIn: value })).not.toThrow();
  });

  it('accepts numeric expiresIn in whole seconds', () => {
    expect(() =>
      assertAuthModuleOptions({
        ...server,
        accessTokenExpiresIn: 900,
        refreshTokenExpiresIn: 604800,
      }),
    ).not.toThrow();
  });

  it.each([0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 1e21])(
    'rejects numeric expiresIn %s',
    value => {
      expect(() => assertAuthModuleOptions({ ...server, accessTokenExpiresIn: value })).toThrow(
        'accessTokenExpiresIn',
      );
    },
  );

  it.each([null, undefined, 'x', 42])('rejects non-object options (%s)', value => {
    expect(() => assertAuthModuleOptions(value)).toThrow(/options/);
  });

  it.each(['issuer', 'audience'])('rejects empty or missing %s', field => {
    expect(() => assertAuthModuleOptions({ ...server, [field]: '' })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: '   ' })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: undefined })).toThrow(field);
  });

  it('rejects a non-string audience such as an array', () => {
    expect(() => assertAuthModuleOptions({ ...server, audience: ['a', 'b'] })).toThrow('audience');
  });

  it.each(['accessTokenExpiresIn', 'refreshTokenExpiresIn'])('requires %s', field => {
    expect(() => assertAuthModuleOptions({ ...server, [field]: undefined })).toThrow(field);
    expect(() => assertAuthModuleOptions({ ...server, [field]: '' })).toThrow(field);
  });

  it('never echoes option values in the error', () => {
    const secret = '-----BEGIN PRIVATE KEY-----secret';
    const err = captureError(() =>
      assertAuthModuleOptions({ ...server, keyStore: secret, issuer: secret }),
    );
    expect(err.message).not.toContain('secret');
  });
});

describe('assertAuthClientModuleOptions', () => {
  it('accepts public keys', () => {
    expect(() => assertAuthClientModuleOptions(client)).not.toThrow();
  });

  it('accepts an https jwksUrl', () => {
    expect(() =>
      assertAuthClientModuleOptions({ issuer: 'i', audience: 'a', jwksUrl }),
    ).not.toThrow();
  });

  it('client: requires exactly one of keys or jwksUrl', () => {
    expect(() => assertAuthClientModuleOptions({ issuer: 'i', audience: 'a' })).toThrow(
      /exactly one of keys or jwksUrl/,
    );
    expect(() => assertAuthClientModuleOptions({ ...client, jwksUrl })).toThrow(
      /exactly one of keys or jwksUrl/,
    );
  });

  it.each([[[]], [{}], [[null]]])('client: keys must be a non-empty array (%j)', keys => {
    expect(() => assertAuthClientModuleOptions({ ...client, keys })).toThrow('keys');
  });

  it('client: keys must not carry a privateKey', () => {
    expect(() =>
      assertAuthClientModuleOptions({ ...client, keys: [{ privateKey: 'pem' }] }),
    ).toThrow(/privateKey/);
  });

  it.each([
    ['HS256', ['HS256']],
    ['empty', []],
    ['EdDSA', ['Ed25519', 'EdDSA']],
    ['none', ['none']],
    ['not an array', 'RS256'],
    // eslint-disable-next-line no-sparse-arrays
    ['a hole', ['Ed25519', , 'ES256']],
  ])(
    'client: algorithms must be a non-empty subset of SIGNING_ALGORITHMS (%s)',
    (_, algorithms) => {
      expect(() => assertAuthClientModuleOptions({ ...client, algorithms })).toThrow('algorithms');
    },
  );

  it('accepts a subset of SIGNING_ALGORITHMS', () => {
    expect(() =>
      assertAuthClientModuleOptions({ ...client, algorithms: ['ES256', 'Ed25519'] }),
    ).not.toThrow();
  });

  it.each(['issuer', 'audience'])('rejects empty %s', field => {
    expect(() => assertAuthClientModuleOptions({ ...client, [field]: '' })).toThrow(field);
  });

  it('rejects an http jwksUrl unless explicitly allowed', () => {
    const opts = { issuer: 'i', audience: 'a', jwksUrl: 'http://auth.local/jwks.json' };
    expect(() => assertAuthClientModuleOptions(opts)).toThrow(/https/);
    expect(() =>
      assertAuthClientModuleOptions({ ...opts, allowInsecureJwksUrl: true }),
    ).not.toThrow();
  });

  it.each(['file:///etc/jwks.json', 'data:application/json,{}', 'ftp://auth.local/jwks.json'])(
    'allowInsecureJwksUrl only unlocks http, not %s',
    value => {
      expect(() =>
        assertAuthClientModuleOptions({
          issuer: 'i',
          audience: 'a',
          jwksUrl: value,
          allowInsecureJwksUrl: true,
        }),
      ).toThrow('jwksUrl');
    },
  );

  it.each(['not a url', 42])('rejects a malformed jwksUrl (%j)', value => {
    expect(() =>
      assertAuthClientModuleOptions({ issuer: 'i', audience: 'a', jwksUrl: value }),
    ).toThrow('jwksUrl');
  });
});

describe('client boolean options', () => {
  const remote = { issuer: 'i', audience: 'a', jwksUrl };

  it.each(['false', 'true', 1, null])('allowGenericTyp must be boolean: %j fails', value => {
    const err = captureError(() =>
      assertAuthClientModuleOptions({ ...client, allowGenericTyp: value }),
    );
    expect(err.message).toMatch(/allowGenericTyp must be a boolean/);
    expect(err.message).not.toContain(JSON.stringify(value));
  });

  it.each(['false', 'true', 1, null])('allowInsecureJwksUrl: %j fails', value => {
    expect(() => assertAuthClientModuleOptions({ ...remote, allowInsecureJwksUrl: value })).toThrow(
      /allowInsecureJwksUrl must be a boolean/,
    );
  });

  it('allowInsecureJwksUrl: "true" does not unlock an http jwksUrl', () => {
    expect(() =>
      assertAuthClientModuleOptions({
        ...remote,
        jwksUrl: 'http://auth.local/jwks.json',
        allowInsecureJwksUrl: 'true',
      }),
    ).toThrow(/allowInsecureJwksUrl must be a boolean/);
  });

  it.each([undefined, true, false])('accepts %s for both', value => {
    expect(() =>
      assertAuthClientModuleOptions({ ...client, allowGenericTyp: value }),
    ).not.toThrow();
    expect(() =>
      assertAuthClientModuleOptions({ ...remote, allowInsecureJwksUrl: value }),
    ).not.toThrow();
  });
});

describe('removed and misplaced options', () => {
  it.each([true, false])(
    'client rejects allowMissingTokenUse with the migration hint (%s)',
    value => {
      expect(() =>
        assertAuthClientModuleOptions({ ...client, allowMissingTokenUse: value }),
      ).toThrow('allowMissingTokenUse was removed; use allowGenericTyp');
    },
  );

  it.each([true, false])('issuer rejects allowGenericTyp with the hint (%s)', value => {
    expect(() => assertAuthModuleOptions({ ...server, allowGenericTyp: value })).toThrow(
      'allowGenericTyp is an AuthenticationClientModule option',
    );
  });
});

describe('clockToleranceSec', () => {
  it.each([0, 30, 300])('accepts %s', value => {
    expect(() => assertAuthModuleOptions({ ...server, clockToleranceSec: value })).not.toThrow();
    expect(() =>
      assertAuthClientModuleOptions({ ...client, clockToleranceSec: value }),
    ).not.toThrow();
  });

  it.each([-1, 301, Number.NaN, Number.POSITIVE_INFINITY, '30'])(
    'clockToleranceSec must be a finite number in [0, 300] (%s)',
    value => {
      expect(() => assertAuthModuleOptions({ ...server, clockToleranceSec: value })).toThrow(
        'clockToleranceSec',
      );
      expect(() => assertAuthClientModuleOptions({ ...client, clockToleranceSec: value })).toThrow(
        'clockToleranceSec',
      );
    },
  );
});

function captureError(fn: () => void): Error {
  try {
    fn();
  } catch (error) {
    return error as Error;
  }
  throw new Error('expected function to throw');
}

describe('revocationStore', () => {
  const ok = { revoke: () => Promise.resolve(), isRevoked: () => Promise.resolve(false) };

  it('revocationStore shape is validated on both modules', () => {
    expect(() => assertAuthModuleOptions({ ...server, revocationStore: ok })).not.toThrow();
    expect(() => assertAuthClientModuleOptions({ ...client, revocationStore: ok })).not.toThrow();
    for (const bad of [
      {},
      null,
      'store',
      { revoke: () => undefined },
      { isRevoked: () => false },
    ]) {
      expect(() => assertAuthModuleOptions({ ...server, revocationStore: bad })).toThrow(
        'revocationStore',
      );
      expect(() => assertAuthClientModuleOptions({ ...client, revocationStore: bad })).toThrow(
        'revocationStore',
      );
    }
  });
});

describe('guard options (both modules)', () => {
  const cases: [string, unknown, string][] = [
    ['globalGuard', 'false', 'globalGuard must be a boolean'],
    ['globalGuard', 0, 'globalGuard must be a boolean'],
    ['extractors', [], 'extractors must be a non-empty array of functions'],
    ['extractors', 'bearer', 'extractors must be a non-empty array of functions'],
    ['extractors', [() => undefined, 'x'], 'extractors must be a non-empty array of functions'],
    // eslint-disable-next-line no-sparse-arrays
    ['extractors', [, () => undefined], 'extractors must be a non-empty array of functions'],
    ['validateUser', 'yes', 'validateUser must be a function'],
  ];

  it.each(cases)('rejects a bad %s (%j) on both modules', (field, value, message) => {
    expect(() => assertAuthModuleOptions({ ...server, [field]: value })).toThrow(message);
    expect(() => assertAuthClientModuleOptions({ ...client, [field]: value })).toThrow(message);
  });

  it('accepts valid values', () => {
    const ok = { globalGuard: false, extractors: [() => undefined], validateUser: () => true };
    expect(() => assertAuthModuleOptions({ ...server, ...ok })).not.toThrow();
    expect(() => assertAuthClientModuleOptions({ ...client, ...ok })).not.toThrow();
  });
});

describe('unknown options', () => {
  const useFactory = (): unknown => server;

  it.each([
    [
      'issuer',
      () => assertAuthModuleOptions({ ...server, sessionMaxAgee: '30d' }),
      'sessionMaxAgee',
    ],
    ['issuer, undefined', () => assertAuthModuleOptions({ ...server, isuer: undefined }), 'isuer'],
    [
      'client',
      () => assertAuthClientModuleOptions({ ...client, revocationstore: {} }),
      'revocationstore',
    ],
    ['issuer async', () => assertAuthModuleAsyncOptions({ useFactory, imprts: [] }), 'imprts'],
    [
      'client async',
      () => assertAuthClientModuleAsyncOptions({ useFactory, useClass: Map }),
      'useClass',
    ],
  ])('names a mistyped option (%s)', (_case, run, name) => {
    expect(run).toThrow(`Invalid options: unknown option "${name}"`);
  });

  it('reports the unknown name before the option it was meant to be', () => {
    const { issuer, ...rest } = server;
    expect(() => assertAuthModuleOptions({ ...rest, isuer: issuer })).toThrow(
      'unknown option "isuer"',
    );
  });

  it('says where an option of the other module belongs', () => {
    expect(() => assertAuthModuleOptions({ ...server, jwksUrl })).toThrow(
      '[AuthenticationModule] Invalid options: jwksUrl is an AuthenticationClientModule option',
    );
    expect(() =>
      assertAuthClientModuleOptions({ ...client, onAuthEvent: () => undefined }),
    ).toThrow(
      '[AuthenticationClientModule] Invalid options: onAuthEvent is an AuthenticationModule option',
    );
  });

  it('says that a module option next to useFactory must come from it', () => {
    expect(() => assertAuthModuleAsyncOptions({ useFactory, globalGuard: false })).toThrow(
      '[AuthenticationModule] Invalid options: globalGuard must be returned by useFactory, not set next to it',
    );
    expect(() => assertAuthClientModuleAsyncOptions({ useFactory, globalGuard: false })).toThrow(
      '[AuthenticationClientModule] Invalid options: globalGuard must be returned by useFactory, not set next to it',
    );
  });

  it.each([
    ['issuer', AuthenticationModule],
    ['client', AuthenticationClientModule],
  ])('registerAsync itself refuses it, before the factory runs (%s)', (_case, module) => {
    const factory = vi.fn();
    const options = { useFactory: factory, globalGuard: false };
    expect(() => module.registerAsync(options)).toThrow(
      'globalGuard must be returned by useFactory',
    );
    expect(factory).not.toHaveBeenCalled();
  });

  it.each([
    ['a symbol', Symbol('s3cret')],
    ['as long as a base64url key', 'A'.repeat(43)],
    ['a PEM line', '-----BEGIN'],
  ])('does not print a name that is not an option name (%s)', (_case, name) => {
    let message = '';
    try {
      assertAuthModuleOptions({ ...server, [name]: 1 });
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toBe('[AuthenticationModule] Invalid options: unknown option');
  });

  it('accepts every option of each module, and the async wrappers', () => {
    const shared = {
      issuer: 'auth-service',
      audience: 'orders-api',
      clockToleranceSec: 5,
      globalGuard: true,
      extractors: [() => undefined],
      validateUser: () => true,
      revocationStore: { revoke: () => undefined, isRevoked: () => false },
    };
    const method = (): void => undefined;
    expect(() =>
      assertAuthModuleOptions({
        ...shared,
        keys: undefined,
        keyStore: store,
        accessTokenExpiresIn: 900,
        refreshTokenExpiresIn: '7d',
        sessionMaxAge: '30d',
        refreshTokenStore: {
          save: method,
          find: method,
          consume: method,
          revokeFamily: method,
          revokeSubject: method,
        },
        onAuthEvent: method,
        jwksRoute: false,
      }),
    ).not.toThrow();
    expect(() =>
      assertAuthClientModuleOptions({
        ...shared,
        keys: undefined,
        jwksUrl,
        allowInsecureJwksUrl: false,
        algorithms: ['Ed25519'],
        allowGenericTyp: false,
      }),
    ).not.toThrow();
    const wrapper = { useFactory, inject: [], imports: [] };
    expect(() => assertAuthModuleAsyncOptions({ ...wrapper, jwksRoute: true })).not.toThrow();
    expect(() => assertAuthClientModuleAsyncOptions(wrapper)).not.toThrow();
  });

  it('accepts a config class with state of its own', () => {
    class Config {
      private readonly env = { ISSUER: 'auth-service' };
      readonly audience = 'orders-api';
      readonly keys = client.keys;
      get issuer(): string {
        return this.env.ISSUER;
      }
    }
    expect(() => assertAuthClientModuleOptions(new Config())).not.toThrow();
  });
});
