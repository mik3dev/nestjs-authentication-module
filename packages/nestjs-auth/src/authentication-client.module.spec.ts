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
import { Public } from './decorators';
import { fromCookie } from './verification/extractors';
import { KeyError, type SigningAlgorithm } from '@mik3dev/auth-crypto';
import { AuthenticationClientModule } from './authentication-client.module';
import { JwtClientAuthGuard } from './guards';
import { clientOptions, rsaPair, testPair } from './__fixtures__/keys';
import { bearer, claims, signRaw } from './__fixtures__/tokens';

const jwksOptions = {
  jwksUrl: 'https://auth.example.com/.well-known/jwks.json',
  issuer: 'test-issuer',
  audience: 'test-audience',
};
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

describe('AuthenticationClientModule', () => {
  it.each([
    ['keys', clientOptions],
    ['jwksUrl', jwksOptions],
  ])('register with %s provides the guard', async (_, options) => {
    const module = await compile(AuthenticationClientModule.register(options));
    expect(module.get(JwtClientAuthGuard)).toBeInstanceOf(JwtClientAuthGuard);
  });

  it('register throws synchronously on invalid options', () => {
    expect(() =>
      AuthenticationClientModule.register({ ...jwksOptions, jwksUrl: 'http://x/jwks' }),
    ).toThrow(/https/);
  });

  it('boot fails for an invalid key in keys (KeyError surfaced at boot)', async () => {
    const boot = compile(
      AuthenticationClientModule.register({ ...clientOptions, keys: [{ publicKey: 'nope' }] }),
    );
    await expect(boot).rejects.toBeInstanceOf(KeyError);
  });

  it('boot fails for duplicate kids in keys', async () => {
    const jwk = JSON.stringify(
      (await import('node:crypto')).createPublicKey(testPair.publicKey).export({ format: 'jwk' }),
    );
    await expect(
      compile(
        AuthenticationClientModule.register({
          ...clientOptions,
          // Same key twice, as PEM and as JWK: the thumbprints collide.
          keys: [{ publicKey: testPair.publicKey }, { publicKey: jwk }],
        }),
      ),
    ).rejects.toThrow(/duplicate kid/);
  });

  it('boot fails for the same key under two custom kids (duplicate key)', async () => {
    await expect(
      compile(
        AuthenticationClientModule.register({
          ...clientOptions,
          keys: [
            { publicKey: testPair.publicKey, kid: 'one' },
            { publicKey: testPair.publicKey, kid: 'two' },
          ],
        }),
      ),
    ).rejects.toThrow(/duplicate key/);
  });

  it('boot logs a warning for RSA 2048', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    await compile(
      AuthenticationClientModule.register({
        ...clientOptions,
        keys: [{ publicKey: rsaPair(2048).publicKey }],
      }),
    );
    expect(warn.mock.calls.map(args => String(args[0]))).toEqual([
      expect.stringMatching(/RSA modulus is 2048 bits/),
    ]);
  });

  it('a later change of the algorithms list does not widen what is accepted', async () => {
    const algorithms: SigningAlgorithm[] = ['ES256'];
    const module = await compile(
      AuthenticationClientModule.register({ ...clientOptions, algorithms }),
    );
    algorithms.push('Ed25519');
    const token = await signRaw(claims());
    await expect(
      module.get(JwtClientAuthGuard).canActivate(context(bearer(token))),
    ).rejects.toThrow('Unauthorized');
  });

  it('an unreachable JWKS fails closed (503) without logging the token', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const module = await compile(
      AuthenticationClientModule.register({
        ...jwksOptions,
        jwksUrl: 'http://127.0.0.1:1/.well-known/jwks.json',
        allowInsecureJwksUrl: true,
      }),
    );
    const token = await signRaw(claims());
    await expect(
      module.get(JwtClientAuthGuard).canActivate(context(bearer(token))),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(JSON.stringify(warn.mock.calls)).not.toContain(token);
  });

  it('registerAsync calls the factory once and injects typed dependencies', async () => {
    @Injectable()
    class ConfigService {
      get(): string {
        return 'https://auth.example.com/.well-known/jwks.json';
      }
    }
    @Module({ providers: [ConfigService], exports: [ConfigService] })
    class ConfigModule {}

    const useFactory = vi.fn((config: ConfigService) => ({
      ...jwksOptions,
      jwksUrl: config.get(),
    }));
    const module = await compile(
      AuthenticationClientModule.registerAsync({
        imports: [ConfigModule],
        inject: [ConfigService],
        useFactory,
      }),
    );

    expect(useFactory).toHaveBeenCalledTimes(1);
    expect(module.get(JwtClientAuthGuard)).toBeInstanceOf(JwtClientAuthGuard);
  });

  it.each([
    ['allowGenericTyp', 'false'],
    ['allowInsecureJwksUrl', 'true'],
  ])('%s: %j fails boot (register and registerAsync)', async (field, value) => {
    const options = { ...jwksOptions, [field]: value };
    expect(() => AuthenticationClientModule.register(options as never)).toThrow(
      `${field} must be a boolean`,
    );
    await expect(
      compile(AuthenticationClientModule.registerAsync({ useFactory: () => options as never })),
    ).rejects.toThrow(`${field} must be a boolean`);
  });

  it('a remote JWKS outage is not double-logged by the verifier', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const module = await compile(
      AuthenticationClientModule.register({
        ...jwksOptions,
        jwksUrl: 'http://127.0.0.1:1/.well-known/jwks.json',
        allowInsecureJwksUrl: true,
      }),
    );
    const token = await signRaw(claims());
    await expect(
      module.get(JwtClientAuthGuard).canActivate(context(bearer(token))),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    const messages = warn.mock.calls.map(args => String(args[0]));
    expect(messages.filter(m => m.includes('JWKS refresh failed'))).toHaveLength(1);
    expect(messages.filter(m => m.includes('Key resolution failed'))).toHaveLength(0);
  });

  it('registerAsync fails boot on invalid options', async () => {
    await expect(
      compile(
        AuthenticationClientModule.registerAsync({
          useFactory: () => ({ ...jwksOptions, issuer: '' }),
        }),
      ),
    ).rejects.toThrow('issuer');
  });
});

describe('AuthenticationClientModule global guard', () => {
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

  it('on by default: plain route 401, @Public 200', async () => {
    await withApp([AuthenticationClientModule.register(clientOptions)], async app => {
      await request(app.getHttpServer()).get('/plain').expect(401);
      await request(app.getHttpServer()).get('/open').expect(200);
    });
  });

  it('globalGuard: false leaves routes open', async () => {
    await withApp([AuthenticationClientModule.register({ ...clientOptions, globalGuard: false })], async app => {
      await request(app.getHttpServer()).get('/plain').expect(200);
    });
  });

  it('registerAsync factory returning globalGuard: false leaves routes open', async () => {
    const imports = [
      AuthenticationClientModule.registerAsync({ useFactory: () => ({ ...clientOptions, globalGuard: false }) }),
    ];
    await withApp(imports, async app => {
      await request(app.getHttpServer()).get('/plain').expect(200);
    });
  });

  it('warns once for a CSRF cookie extractor without allowedOrigins, not otherwise', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const cookieWarnings = () =>
      warn.mock.calls.filter(([m]) => String(m).startsWith('Cookie extractor without allowedOrigins'));
    await withApp(
      [AuthenticationClientModule.register({ ...clientOptions, globalGuard: false, extractors: [fromCookie('at')] })],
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
        AuthenticationClientModule.register({
          ...clientOptions,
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
});
