import { afterEach, describe, it, expect, vi } from 'vitest';
import { Test } from '@nestjs/testing';
import {
  Controller,
  Get,
  Injectable,
  Logger,
  Module,
  ServiceUnavailableException,
  type INestApplication,
} from '@nestjs/common';
import request from 'supertest';
import { AuthenticationClientModule } from './authentication-client.module';
import { Public } from './decorators';
import { fromCookie } from './verification/extractors';
import {
  KeyError,
  KeysUnavailableError,
  MemoryKeyStore,
  type KeyStore,
  type ManagedKey,
} from '@mik3dev/auth-crypto';
import { toPublicJwks, type SigningAlgorithm } from './index';
import { AuthenticationModule } from './authentication.module';
import { AuthenticationService } from './authentication.service';
import { JwtAuthGuard } from './guards';
import { MemoryRefreshTokenStore } from './sessions/refresh-token-store';
import { JwksController } from './jwks.controller';
import { clientOptions, rsaPair, serverOptions, testPair } from './__fixtures__/keys';
import { bearer } from './__fixtures__/tokens';
import { mlDsaSupported } from './__fixtures__/ml-dsa';

const payloadOf = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()) as Record<string, unknown>;
const headerOf = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()) as Record<string, unknown>;
const context = (req: object) =>
  ({
    getType: () => 'http',
    getHandler: () => () => undefined,
    getClass: () => Object,
    switchToHttp: () => ({ getRequest: () => req, getResponse: () => undefined }),
  }) as never;

const compile = (dynamicModule: object) =>
  Test.createTestingModule({ imports: [dynamicModule as never] }).compile();

afterEach(() => {
  vi.restoreAllMocks();
});

describe('AuthenticationModule', () => {
  describe('register', () => {
    it('provides the service and the access guard', async () => {
      const module = await compile(AuthenticationModule.register(serverOptions));
      expect(module.get(AuthenticationService)).toBeInstanceOf(AuthenticationService);
      expect(module.get(JwtAuthGuard)).toBeInstanceOf(JwtAuthGuard);
    });

    it('warns once at boot when no refreshTokenStore is configured, with the exact message', async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const module = await compile(AuthenticationModule.register(serverOptions));
      const service = module.get(AuthenticationService);
      const session = await service.issueSession('u1', { amr: ['pwd'] });
      await service.refreshSession(session.refreshToken);
      expect(warn.mock.calls).toEqual([
        [
          'Using in-memory refresh token store: sessions are not shared across instances and are lost on restart',
        ],
      ]);
    });

    it('no warn with a custom store', async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const refreshTokenStore = new MemoryRefreshTokenStore();
      const save = vi.spyOn(refreshTokenStore, 'save');
      const module = await compile(
        AuthenticationModule.register({ ...serverOptions, refreshTokenStore }),
      );
      await module.get(AuthenticationService).issueSession('u1', { amr: ['pwd'] });
      expect(warn).not.toHaveBeenCalled();
      expect(save).toHaveBeenCalledTimes(1);
    });

    it('refreshTokenStore and sessionMaxAge are validated', () => {
      const store = new MemoryRefreshTokenStore();
      for (const refreshTokenStore of [
        null,
        'store',
        {},
        ...['save', 'find', 'consume', 'revokeFamily', 'revokeSubject'].map(missing => ({
          save: store.save,
          find: store.find,
          consume: store.consume,
          revokeFamily: store.revokeFamily,
          revokeSubject: store.revokeSubject,
          [missing]: undefined,
        })),
      ]) {
        expect(() =>
          AuthenticationModule.register({
            ...serverOptions,
            refreshTokenStore: refreshTokenStore as never,
          }),
        ).toThrow(
          'refreshTokenStore must expose save(), find(), consume(), revokeFamily() and revokeSubject()',
        );
      }
      for (const sessionMaxAge of [0, -1, 1.5, '', '15  m', '10', null]) {
        expect(() =>
          AuthenticationModule.register({
            ...serverOptions,
            sessionMaxAge: sessionMaxAge as never,
          }),
        ).toThrow('sessionMaxAge');
      }
      expect(() =>
        AuthenticationModule.register({
          ...serverOptions,
          sessionMaxAge: '30d',
          refreshTokenStore: store,
        }),
      ).not.toThrow();
    });

    it('signs tokens its own guard accepts and its JWKS publishes', async () => {
      const module = await compile(AuthenticationModule.register(serverOptions));
      const { accessToken: token } = await module
        .get(AuthenticationService)
        .issueSession('u1', { amr: ['pwd'] });
      const req: { headers: object; user?: unknown } = bearer(token);
      await expect(module.get(JwtAuthGuard).canActivate(context(req))).resolves.toBe(true);
      expect(req.user).toMatchObject({ sub: 'u1', iss: 'test-issuer', aud: 'test-audience' });

      const { keys } = await module.get(JwksController).getJwks();
      expect(keys.map(k => k.kid)).toEqual([headerOf(token).kid]);
    });

    it('uses a provided keyStore and follows its rotation', async () => {
      const keyStore = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
      const module = await compile(
        AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore }),
      );
      const service = module.get(AuthenticationService);
      const issue = async () => (await service.issueSession('u1', { amr: ['pwd'] })).accessToken;
      const old = await issue();

      const promoted = await keyStore.rotate();
      const fresh = await issue();
      expect(headerOf(fresh).kid).toBe(promoted.kid);
      // Tokens of the retiring key stay valid during the grace period.
      for (const token of [old, fresh]) {
        await expect(module.get(JwtAuthGuard).canActivate(context(bearer(token)))).resolves.toBe(
          true,
        );
      }
    });

    it('a keyStore whose getVerificationKeys rejects at request time: 503 and one throttled Logger.warn', async () => {
      const inner = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
      let down = false;
      const keyStore: KeyStore = {
        getActiveSigningKey: () => inner.getActiveSigningKey(),
        getVerificationKeys: () =>
          down ? Promise.reject(new Error('kms down: secret-detail')) : inner.getVerificationKeys(),
      };
      const module = await compile(
        AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore }),
      );
      const { accessToken: token } = await module
        .get(AuthenticationService)
        .issueSession('u1', { amr: ['pwd'] });
      const guard = module.get(JwtAuthGuard);
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const resolutionLogs = () =>
        warn.mock.calls.filter(args => String(args[0]).includes('Key resolution failed'));
      let clock = Date.now();
      vi.spyOn(Date, 'now').mockImplementation(() => clock);

      down = true;
      await expect(guard.canActivate(context(bearer(token)))).rejects.toThrow(
        new ServiceUnavailableException('Service Unavailable'),
      );
      expect(resolutionLogs()).toEqual([['Key resolution failed']]);

      clock += 29_000; // a second failure within 30 s does not log again
      await expect(guard.canActivate(context(bearer(token)))).rejects.toThrow(
        new ServiceUnavailableException('Service Unavailable'),
      );
      expect(resolutionLogs()).toHaveLength(1);

      clock += 2_000; // past the window: logged again
      await expect(guard.canActivate(context(bearer(token)))).rejects.toThrow(
        new ServiceUnavailableException('Service Unavailable'),
      );
      expect(resolutionLogs()).toHaveLength(2);

      const logged = JSON.stringify(warn.mock.calls);
      expect(logged).not.toContain(token);
      expect(logged).not.toContain('secret-detail');
      expect(logged).not.toContain('PRIVATE KEY');

      down = false; // recovery: valid again, nothing more logged
      await expect(guard.canActivate(context(bearer(token)))).resolves.toBe(true);
      expect(resolutionLogs()).toHaveLength(2);
    });

    it.each<[string, () => Promise<ManagedKey[]>]>([
      ['returns no list of keys', () => Promise.resolve(undefined as never)],
      ['returns an empty list', () => Promise.resolve([])],
      ['throws KeysUnavailableError itself', () => Promise.reject(new KeysUnavailableError())],
    ])('a keyStore that %s at request time: 503 and a warn', async (_name, outage) => {
      const inner = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
      let broken = false;
      const keyStore: KeyStore = {
        getActiveSigningKey: () => inner.getActiveSigningKey(),
        getVerificationKeys: () => (broken ? outage() : inner.getVerificationKeys()),
      };
      const module = await compile(
        AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore }),
      );
      const { accessToken: token } = await module
        .get(AuthenticationService)
        .issueSession('u1', { amr: ['pwd'] });
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      broken = true;
      await expect(
        module.get(JwtAuthGuard).canActivate(context(bearer(token))),
      ).rejects.toBeInstanceOf(ServiceUnavailableException);
      expect(warn.mock.calls).toEqual([['Key resolution failed']]);
    });

    it('an invalid token does not log a key resolution failure', async () => {
      const module = await compile(AuthenticationModule.register(serverOptions));
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      await expect(module.get(JwtAuthGuard).canActivate(context(bearer('a.b.c')))).rejects.toThrow(
        'Unauthorized',
      );
      expect(warn).not.toHaveBeenCalled();
    });

    it('throws synchronously on invalid options', () => {
      expect(() => AuthenticationModule.register({ ...serverOptions, issuer: '' })).toThrow(
        'issuer',
      );
    });

    it('registers JwksController only as a controller', () => {
      const dynamic = AuthenticationModule.register(serverOptions);
      expect(dynamic.controllers).toEqual([JwksController]);
      expect(dynamic.providers).not.toContain(JwksController);
    });

    it('boot fails for an invalid key in keys (KeyError surfaced at boot)', async () => {
      const boot = compile(
        AuthenticationModule.register({ ...serverOptions, keys: [{ privateKey: 'not-a-key' }] }),
      );
      await expect(boot).rejects.toBeInstanceOf(KeyError);
      await expect(boot).rejects.not.toThrow('not-a-key');
    });

    describe('custom keyStore boot checks', () => {
      const bootWith = async (build: (good: ManagedKey) => KeyStore) => {
        const mem = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
        const good = await mem.getActiveSigningKey();
        return compile(
          AuthenticationModule.register({
            ...serverOptions,
            keys: undefined,
            keyStore: build(good),
          }),
        );
      };

      it('rejects duplicate verification kids', async () => {
        const boot = bootWith(good => ({
          getActiveSigningKey: async () => good,
          getVerificationKeys: async () => [good, good],
        }));
        await expect(boot).rejects.toBeInstanceOf(KeyError);
      });

      it('rejects an active key whose kid is not in the verification keys', async () => {
        const boot = bootWith(good => ({
          getActiveSigningKey: async () => good,
          getVerificationKeys: async () => [],
        }));
        await expect(boot).rejects.toBeInstanceOf(KeyError);
      });

      it('rejects an active key without a privateKey', async () => {
        const boot = bootWith(good => {
          const pubOnly = { ...good, privateKey: undefined } as ManagedKey;
          return {
            getActiveSigningKey: async () => pubOnly,
            getVerificationKeys: async () => [pubOnly],
          };
        });
        await expect(boot).rejects.toBeInstanceOf(KeyError);
      });
    });

    it('boot fails for keys without an active signing key', async () => {
      await expect(
        compile(
          AuthenticationModule.register({
            ...serverOptions,
            keys: [{ publicKey: testPair.publicKey }],
          }),
        ),
      ).rejects.toThrow(/privateKey/);
    });

    it('boot logs a warning for RSA 2048', async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const rsa = rsaPair(2048);
      await compile(AuthenticationModule.register({ ...serverOptions, keys: [rsa] }));

      const logged = warn.mock.calls
        .map(args => String(args[0]))
        .filter(message => !message.startsWith('Using in-memory refresh token store'));
      expect(logged).toEqual([expect.stringMatching(/RSA modulus is 2048 bits; 3072/)]);
      expect(logged.join()).not.toContain('PRIVATE KEY');
    });
  });

  describe('registerAsync', () => {
    it('calls the factory exactly once', async () => {
      const useFactory = vi.fn(() => serverOptions);
      await compile(AuthenticationModule.registerAsync({ useFactory }));
      expect(useFactory).toHaveBeenCalledTimes(1);
    });

    it('injects typed dependencies into the factory', async () => {
      @Injectable()
      class ConfigService {
        get(key: 'ISSUER'): string {
          return key === 'ISSUER' ? 'from-config' : '';
        }
      }
      @Module({ providers: [ConfigService], exports: [ConfigService] })
      class ConfigModule {}

      const module = await compile(
        AuthenticationModule.registerAsync({
          imports: [ConfigModule],
          inject: [ConfigService],
          useFactory: (config: ConfigService) => ({
            ...serverOptions,
            issuer: config.get('ISSUER'),
          }),
        }),
      );

      const { accessToken } = await module
        .get(AuthenticationService)
        .issueSession('u1', { amr: ['pwd'] });
      expect(payloadOf(accessToken).iss).toBe('from-config');
    });

    it('fails boot when the factory returns invalid options', async () => {
      await expect(
        compile(
          AuthenticationModule.registerAsync({
            useFactory: () => ({ ...serverOptions, audience: '' }),
          }),
        ),
      ).rejects.toThrow('audience');
    });

    it('fails boot when the factory rejects', async () => {
      await expect(
        compile(
          AuthenticationModule.registerAsync({
            useFactory: () => Promise.reject(new Error('secret manager down')),
          }),
        ),
      ).rejects.toThrow('secret manager down');
    });
  });
});

describe('AuthenticationModule global guard', () => {
  @Controller('plain')
  class PlainController {
    @Get()
    plain() {
      return { ok: true };
    }
  }
  @Public()
  @Controller('open')
  class OpenController {
    @Get()
    open() {
      return { ok: true };
    }
  }

  const boot = async (imports: object[]) => {
    @Module({ imports: imports as never[], controllers: [PlainController, OpenController] })
    class AppModule {}
    const ref = await Test.createTestingModule({ imports: [AppModule] }).compile();
    const app = ref.createNestApplication({ logger: false });
    await app.init();
    return app;
  };
  const withApp = async (imports: object[], run: (app: INestApplication) => Promise<void>) => {
    const app = await boot(imports);
    try {
      await run(app);
    } finally {
      await app.close();
    }
  };

  it('on by default: plain route 401, @Public 200, JWKS 200', async () => {
    await withApp([AuthenticationModule.register(serverOptions)], async app => {
      await request(app.getHttpServer()).get('/plain').expect(401);
      await request(app.getHttpServer()).get('/open').expect(200);
      await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(200);
    });
  });

  it('globalGuard: false leaves routes open', async () => {
    await withApp(
      [AuthenticationModule.register({ ...serverOptions, globalGuard: false })],
      async app => {
        await request(app.getHttpServer()).get('/plain').expect(200);
      },
    );
  });

  it('registerAsync factory returning globalGuard: false leaves routes open', async () => {
    const imports = [
      AuthenticationModule.registerAsync({
        useFactory: () => ({ ...serverOptions, globalGuard: false }),
      }),
    ];
    await withApp(imports, async app => {
      await request(app.getHttpServer()).get('/plain').expect(200);
    });
  });

  describe('jwksRoute: false', () => {
    const JWKS = '/.well-known/jwks.json';
    const off = {
      register: () => AuthenticationModule.register({ ...serverOptions, jwksRoute: false }),
      registerAsync: () =>
        AuthenticationModule.registerAsync({ jwksRoute: false, useFactory: () => serverOptions }),
    };

    it.each(['register', 'registerAsync'] as const)(
      '%s: no JWKS route, tokens are still issued and accepted',
      async how => {
        await withApp([off[how]()], async app => {
          await request(app.getHttpServer()).get(JWKS).expect(404);
          const { accessToken } = await app
            .get(AuthenticationService)
            .issueSession('u1', { amr: ['pwd'] });
          await request(app.getHttpServer())
            .get('/plain')
            .set('Authorization', `Bearer ${accessToken}`)
            .expect(200);
        });
      },
    );

    it('the app can serve the same path itself with toPublicJwks', async () => {
      const keyStore = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
      @Public()
      @Controller('.well-known')
      class OwnJwksController {
        @Get('jwks.json')
        async jwks() {
          return { own: true, ...toPublicJwks(await keyStore.getVerificationKeys()) };
        }
      }
      @Module({ controllers: [OwnJwksController] })
      class OwnJwksModule {}

      const auth = AuthenticationModule.register({
        ...serverOptions,
        keys: undefined,
        keyStore,
        jwksRoute: false,
      });
      await withApp([auth, OwnJwksModule], async app => {
        const { body } = await request(app.getHttpServer()).get(JWKS).expect(200);
        const active = await keyStore.getActiveSigningKey();
        expect(body).toMatchObject({ own: true });
        expect((body as { keys: { kid: string }[] }).keys.map(k => k.kid)).toContain(active.kid);
      });
    });

    it.each([undefined, true])(
      '%s keeps the route with register and registerAsync',
      async value => {
        for (const auth of [
          AuthenticationModule.register({ ...serverOptions, jwksRoute: value }),
          AuthenticationModule.registerAsync({ jwksRoute: value, useFactory: () => serverOptions }),
        ]) {
          await withApp([auth], async app => {
            await request(app.getHttpServer()).get(JWKS).expect(200);
          });
        }
      },
    );

    it.each(['false', 0, null])('a non-boolean (%j) throws at registration', value => {
      const message = 'jwksRoute must be a boolean';
      expect(() =>
        AuthenticationModule.register({ ...serverOptions, jwksRoute: value as never }),
      ).toThrow(message);
      expect(() =>
        AuthenticationModule.registerAsync({
          jwksRoute: value as never,
          useFactory: () => serverOptions,
        }),
      ).toThrow(message);
    });

    it.each([true, false, undefined])(
      'returned by the factory (%s) fails boot instead of doing nothing',
      async value => {
        await expect(
          boot([
            AuthenticationModule.registerAsync({
              useFactory: () => ({ ...serverOptions, jwksRoute: value }),
            }),
          ]),
        ).rejects.toThrow('jwksRoute must be set next to useFactory, not returned by it');
      },
    );

    it('inherited from a config class, it fails boot too', async () => {
      class Config {
        get jwksRoute() {
          return false;
        }
      }
      await expect(
        boot([
          AuthenticationModule.registerAsync({
            useFactory: () => Object.assign(new Config(), serverOptions),
          }),
        ]),
      ).rejects.toThrow('jwksRoute must be set next to useFactory, not returned by it');
    });
  });

  it('issuer + client both default: boot fails with the exact message; client globalGuard: false boots', async () => {
    const message =
      'AuthenticationModule and AuthenticationClientModule both install the global guard; set globalGuard: false on one of them';
    await expect(
      boot([
        AuthenticationModule.register(serverOptions),
        AuthenticationClientModule.register(clientOptions),
      ]),
    ).rejects.toThrow(message);
    await withApp(
      [
        AuthenticationModule.register(serverOptions),
        AuthenticationClientModule.register({ ...clientOptions, globalGuard: false }),
      ],
      async app => {
        await request(app.getHttpServer()).get('/plain').expect(401);
      },
    );
  });

  it('warns once for a CSRF cookie extractor without allowedOrigins, not otherwise', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const cookieWarnings = () =>
      warn.mock.calls.filter(([m]) =>
        String(m).startsWith('Cookie extractor without allowedOrigins'),
      );
    await withApp(
      [
        AuthenticationModule.register({
          ...serverOptions,
          globalGuard: false,
          extractors: [fromCookie('at')],
        }),
      ],
      async () => undefined,
    );
    expect(cookieWarnings()).toEqual([
      [
        'Cookie extractor without allowedOrigins: browsers that do not send Sec-Fetch-Site will be refused',
      ],
    ]);
    warn.mockClear();
    await withApp(
      [
        AuthenticationModule.register({
          ...serverOptions,
          globalGuard: false,
          extractors: [
            fromCookie('at', { allowedOrigins: ['https://app.test'] }),
            fromCookie('rt', { csrf: false }),
          ],
        }),
      ],
      async () => undefined,
    );
    expect(cookieWarnings()).toHaveLength(0);
  });

  it('with several active keys, logs at boot which one signs the access tokens', async () => {
    const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
    const lines = () => log.mock.calls.map(([m]) => String(m)).filter(m => m.includes('active keys'));
    const boot = async (alg: SigningAlgorithm[]) => {
      const keyStore = await MemoryKeyStore.generate({ alg, gracePeriodMs: 1000 });
      const ref = await Test.createTestingModule({
        imports: [AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore })],
      }).compile();
      await ref.close();
      return (await keyStore.getActiveSigningKey()).kid;
    };
    await boot(['Ed25519']);
    expect(lines()).toEqual([]);
    const kid = await boot(['ES256', 'Ed25519']);
    expect(lines()).toEqual([`2 active keys: access tokens are signed with ES256 (kid ${kid})`]);
  });

  it.runIf(mlDsaSupported())(
    'does not warn for a second ML-DSA-65 key that never signs access tokens',
    async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
      const boot = async (alg: SigningAlgorithm[]) => {
        const keyStore = await MemoryKeyStore.generate({ alg, gracePeriodMs: 1000 });
        const extractors = [fromCookie('at', { allowedOrigins: ['https://app.test'] })];
        const ref = await Test.createTestingModule({
          imports: [
            AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore, extractors }),
          ],
        }).compile();
        await ref.close();
        return warn.mock.calls.filter(([m]) => String(m).startsWith('ML-DSA-65 access tokens')).length;
      };
      expect(await boot(['Ed25519', 'ML-DSA-65'])).toBe(0);
      expect(await boot(['ML-DSA-65', 'Ed25519'])).toBe(1);
    },
  );

  it.runIf(mlDsaSupported())(
    'warns for an ML-DSA-65 issuer key with a cookie extractor, not for Ed25519',
    async () => {
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const mlDsaWarnings = () =>
        warn.mock.calls.filter(([m]) =>
          String(m).startsWith('ML-DSA-65 access tokens are about 4.7 KB or more'),
        );
      const keyStore = await MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs: 1000 });
      const opts = {
        issuer: serverOptions.issuer,
        audience: serverOptions.audience,
        accessTokenExpiresIn: serverOptions.accessTokenExpiresIn,
        refreshTokenExpiresIn: serverOptions.refreshTokenExpiresIn,
        globalGuard: false,
        extractors: [fromCookie('at', { allowedOrigins: ['https://app.test'] })],
      };
      await withApp([AuthenticationModule.register({ ...opts, keyStore })], async () => undefined);
      expect(mlDsaWarnings()).toEqual([
        [
          'ML-DSA-65 access tokens are about 4.7 KB or more, above the 4096-byte cookie limit; prefer the Authorization header',
        ],
      ]);
      warn.mockClear();
      await withApp(
        [AuthenticationModule.register({ ...opts, keys: serverOptions.keys })],
        async () => undefined,
      );
      expect(mlDsaWarnings()).toHaveLength(0);
    },
  );

  it.runIf(!mlDsaSupported())(
    'issuer boot with an AKP JWK key fails with the gate message',
    async () => {
      // Never a usable key: on this Node the gate refuses it before any parsing.
      const akp = JSON.stringify({ kty: 'AKP', alg: 'ML-DSA-65', pub: 'AAAA', priv: 'AAAA' });
      await expect(
        compile(AuthenticationModule.register({ ...serverOptions, keys: [{ privateKey: akp }] })),
      ).rejects.toThrow(new KeyError('ML-DSA-65 requires Node >= 24.7.0'));
    },
  );

  it('does not warn for the client module', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    await withApp(
      [AuthenticationClientModule.register({ ...clientOptions, extractors: [fromCookie('at')] })],
      async () => undefined,
    );
    expect(
      warn.mock.calls.filter(([m]) => String(m).startsWith('ML-DSA-65 access tokens')),
    ).toHaveLength(0);
  });
});
