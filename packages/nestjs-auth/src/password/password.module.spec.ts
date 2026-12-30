import { randomBytes } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { describe, expect, it } from 'vitest';
import { Test } from '@nestjs/testing';
import {
  Controller,
  Get,
  Injectable,
  Module,
  ServiceUnavailableException,
  type CallHandler,
  type DynamicModule,
  type ExecutionContext,
  type INestApplication,
  type NestInterceptor,
} from '@nestjs/common';
import { APP_INTERCEPTOR, ModuleRef, ModulesContainer } from '@nestjs/core';
import { catchError, type Observable } from 'rxjs';
import request from 'supertest';
import { createPasswordHasher } from '@mik3dev/auth-password';
import { generateKek } from '@mik3dev/auth-envelope';
import { argon2Supported } from '../__fixtures__/argon2';
import { envelopeSupported } from '../__fixtures__/envelope';
import { ENVELOPE, EnvelopeModule, type Envelope, type KekInput } from '../envelope';
import {
  PasswordModule,
  PasswordQueueFullError,
  PasswordService,
  type PasswordHasher,
} from './index';

const FAST = { memoryKiB: 19456, passes: 2 } as const;
const PASSWORD = 'correct horse battery staple';

const boot = async (...imports: DynamicModule[]) => {
  const module = await Test.createTestingModule({ imports }).compile();
  const app = module.createNestApplication();
  await app.init();
  return app;
};

/** Every provider instance of the PasswordModule's own Nest module, after boot. */
const passwordProviders = (app: INestApplication) => {
  const modules = [...app.get(ModulesContainer).values()];
  const own = modules.find(m => m.metatype === PasswordModule);
  expect(own).toBeDefined();
  // Baseline: what Nest adds to every module (read from the testing root module, which declares
  // no providers), plus each module's own class token. No hardcoded list of Nest internals.
  const root = modules.find(m => m.metatype?.name === 'RootTestModule');
  expect(root).toBeDefined();
  const internal = new Set<unknown>([...root!.providers.keys(), root!.metatype, PasswordModule]);
  return [...own!.providers.entries()].map(([token, wrapper]) => ({
    token,
    instance: wrapper.instance as unknown,
    declared: !internal.has(token),
  }));
};

/** True when `value` is `target`, holds it, or holds a byte view equal to `bytes` (own props, depth-limited). */
const holds = (value: unknown, target: object, bytes: Uint8Array, depth = 5): boolean => {
  if (value === target) return true;
  if (value instanceof Uint8Array) return Buffer.from(value).equals(Buffer.from(bytes));
  if (depth === 0 || typeof value !== 'object' || value === null) return false;
  return Reflect.ownKeys(value).some(k => {
    const d = Object.getOwnPropertyDescriptor(value, k);
    return d !== undefined && 'value' in d && holds(d.value, target, bytes, depth - 1);
  });
};

describe.skipIf(!argon2Supported())('PasswordModule', () => {
  it('register provides PasswordService by class token', async () => {
    const app = await boot(PasswordModule.register({ hasher: FAST }));
    const service = app.get(PasswordService);
    expect(service).toBeInstanceOf(PasswordService);
    const hash = await service.hash(PASSWORD);
    expect(await service.verify(hash, PASSWORD)).toBe(true);
    await app.close();
  });

  it.each([
    ['no argument', () => PasswordModule.register()],
    ['undefined', () => PasswordModule.register(undefined)],
  ])('register with %s boots with the defaults', async (_, make) => {
    const app = await boot(make());
    const service = app.get(PasswordService);
    expect((await service.check(PASSWORD)).ok).toBe(true);
    await app.close();
  });

  it('a full queue is a 503 with the interceptor of the README, for a known and an unknown user alike', async () => {
    @Injectable()
    class PasswordQueueFullInterceptor implements NestInterceptor {
      intercept(_context: ExecutionContext, next: CallHandler): Observable<unknown> {
        return next.handle().pipe(
          catchError((error: unknown) => {
            throw error instanceof PasswordQueueFullError ? new ServiceUnavailableException() : error;
          }),
        );
      }
    }
    const hash = await createPasswordHasher(FAST).hash(PASSWORD);
    @Controller()
    class LoginController {
      constructor(private readonly passwords: PasswordService) {}
      @Get('known')
      known() {
        return this.passwords.verifyAndRehash(hash, PASSWORD);
      }
      @Get('unknown')
      unknown() {
        return this.passwords.verifyDummy(PASSWORD);
      }
    }
    @Module({
      controllers: [LoginController],
      providers: [{ provide: APP_INTERCEPTOR, useClass: PasswordQueueFullInterceptor }],
    })
    class LoginModule {}
    const app = await boot(
      PasswordModule.register({ hasher: { ...FAST, maxConcurrency: 1, maxQueue: 0 } }),
      { module: LoginModule },
    );
    // Holds the only slot until both requests have been answered: it is taken again in the same
    // microtask run that frees it, so no request gets in between.
    let answered = false;
    const service = app.get(PasswordService);
    const busy = (async () => {
      while (!answered) await service.verifyDummy(PASSWORD).catch(() => undefined);
    })();
    const get = (path: string) => request(app.getHttpServer() as never).get(path);
    try {
      for (const path of ['/known', '/unknown']) {
        const { status, body } = await get(path);
        expect({ status, body }).toEqual({
          status: 503,
          body: { statusCode: 503, message: 'Service Unavailable' },
        });
      }
    } finally {
      answered = true;
      await busy;
    }
    expect((await get('/known')).body).toEqual({ ok: true });
    await app.close();
  });

  it('/password re-exports the PasswordHasher type (constructor signature)', () => {
    const hasher: PasswordHasher = createPasswordHasher(FAST);
    expect(new PasswordService(hasher, {})).toBeInstanceOf(PasswordService);
  });

  it('a feature module injects PasswordService without importing PasswordModule (global)', async () => {
    @Injectable()
    class Consumer {
      constructor(readonly passwords: PasswordService) {}
    }
    @Module({ providers: [Consumer] })
    class Feature {}
    const module = await Test.createTestingModule({
      imports: [PasswordModule.register({ hasher: FAST }), Feature],
    }).compile();
    expect(module.get(Consumer).passwords).toBe(module.get(PasswordService));
    await module.close();
  });

  it('registerAsync injects a config provider and runs the factory once', async () => {
    const CONFIG = Symbol('CONFIG');
    @Module({ providers: [{ provide: CONFIG, useValue: 20 }], exports: [CONFIG] })
    class ConfigModule {}
    let calls = 0;
    const app = await boot(
      PasswordModule.registerAsync({
        imports: [ConfigModule],
        inject: [CONFIG],
        useFactory: async (minLength: number) => {
          calls += 1;
          return { hasher: FAST, policy: { minLength } };
        },
      }),
    );
    expect((await app.get(PasswordService).check('nineteen characters')).problems).toEqual(['too_short']);
    expect(calls).toBe(1);
    await app.close();
  });

  it.each([null, undefined, 'hasher', 42])(
    'registerAsync rejects a non-object factory result (%s)',
    async value => {
      await expect(
        boot(PasswordModule.registerAsync({ useFactory: () => value as never })),
      ).rejects.toThrow(/^invalid password module options$/);
    },
  );

  it('registerAsync propagates a throwing factory', async () => {
    await expect(
      boot(
        PasswordModule.registerAsync({
          useFactory: () => {
            throw new Error('config unavailable');
          },
        }),
      ),
    ).rejects.toThrow('config unavailable');
  });

  it('unknown top-level keys fail boot (register and registerAsync)', async () => {
    await expect(boot(PasswordModule.register({ hashr: FAST } as never))).rejects.toThrow(
      /^invalid password module options$/,
    );
    await expect(
      boot(PasswordModule.registerAsync({ useFactory: () => ({ extra: undefined }) as never })),
    ).rejects.toThrow(/^invalid password module options$/);
  });

  it('a polluted Object.prototype key is ignored', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.policy = { minLength: 1000 };
    try {
      const app = await boot(PasswordModule.register({ hasher: FAST }));
      expect((await app.get(PasswordService).check(PASSWORD)).ok).toBe(true);
      await app.close();
    } finally {
      delete proto.policy;
    }
  });

  it('fails boot when registered twice in one app', async () => {
    @Module({ imports: [PasswordModule.register({ hasher: FAST })] })
    class Feature {}
    await expect(
      Test.createTestingModule({ imports: [PasswordModule.register({ hasher: FAST }), Feature] })
        .compile()
        .then(m => m.createNestApplication().init()),
    ).rejects.toThrow(
      'PasswordModule is registered more than once in this application; register it once (it is global)',
    );
  });

  it('two apps in one process keep their own services', async () => {
    const pepper = (id: string) => ({ id, secret: randomBytes(32), current: true });
    const a = await boot(PasswordModule.register({ hasher: { ...FAST, peppers: [pepper('a')] } }));
    const b = await boot(PasswordModule.register({ hasher: { ...FAST, peppers: [pepper('a')] } }));
    const sa = a.get(PasswordService);
    const sb = b.get(PasswordService);
    expect(sa).not.toBe(sb);
    const hash = await sa.hash(PASSWORD);
    expect(await sa.verify(hash, PASSWORD)).toBe(true);
    expect(await sb.verify(hash, PASSWORD)).toBe(false);
    await a.close();
    await b.close();
  });

  it.each(['register', 'registerAsync'] as const)(
    'DI holds only PasswordService (own token); no provider is or holds the options or pepper bytes (%s)',
    async mode => {
      const secret = randomBytes(32);
      const original = Buffer.from(secret);
      const options = { hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] } };
      const app = await boot(
        mode === 'register'
          ? PasswordModule.register(options)
          : PasswordModule.registerAsync({ useFactory: () => options }),
      );
      const service = app.get(PasswordService);
      const providers = passwordProviders(app);
      expect(providers.filter(p => p.declared).map(p => p.token)).toEqual([PasswordService]);
      expect(app.get(PasswordService)).toBe(service);
      // The walk reads own properties only: the service's #private hasher (which keeps its own
      // pepper copy, spec 7.2) is out of its reach by design; it proves no *other* provider leaks.
      for (const { token, instance } of providers) {
        if (token === ModuleRef || token === ModulesContainer) continue; // Nest internals
        expect(holds(instance, options, original)).toBe(false);
      }
      // registerAsync zeroes the factory result's pepper; register never mutates caller input.
      expect(secret.equals(original)).toBe(mode === 'register');
      expect(providers.some(p => p.instance === options)).toBe(false);
      expect(
        [...app.get(ModulesContainer).values()].find(m => m.metatype === PasswordModule)?.exports,
      ).toEqual(new Set([PasswordService]));
      await app.close();
    },
  );

  describe.skipIf(!envelopeSupported())('pepper sealed with EnvelopeModule', () => {
    it('registerAsync opens the pepper with ENVELOPE; the module zeroes the opened buffer after boot', async () => {
      const CONTEXT = 'boot:password-pepper:p1';
      const kek: KekInput = {
        id: 'k1',
        mode: 'aes-kw',
        key: generateKek('aes-kw').key,
        current: true,
      };
      const plain = randomBytes(32);
      // Seal with a standalone module instance; the app below opens it.
      const sealer = await boot(EnvelopeModule.register({ keks: [kek] }));
      const sealed = await sealer.get<Envelope>(ENVELOPE).seal(plain, CONTEXT);
      await sealer.close();

      let opened: Buffer | undefined;
      const app = await boot(
        EnvelopeModule.register({ keks: [kek] }),
        PasswordModule.registerAsync({
          inject: [ENVELOPE],
          useFactory: async (envelope: Envelope) => {
            // Documented pattern: return the opened pepper, do not zero it; the module does.
            opened = await envelope.open(sealed, CONTEXT);
            return {
              hasher: { ...FAST, peppers: [{ id: 'p1', secret: opened, current: true }] },
            };
          },
        }),
      );
      const service = app.get(PasswordService);
      const hash = await service.hash(PASSWORD);
      expect(hash).toContain(',pv=p1$');
      expect(opened!.every(b => b === 0)).toBe(true);
      expect(await service.verify(hash, PASSWORD)).toBe(true);
      // The hash was made with the real pepper, not with the zeroed buffer.
      const reference = createPasswordHasher({
        ...FAST,
        peppers: [{ id: 'p1', secret: plain, current: true }],
      });
      expect(await reference.verify(hash, PASSWORD)).toBe(true);
      await app.close();
    });
  });

  it.each([
    ['an unknown string key', { extra: 1 }],
    ['a symbol key', { [Symbol('x')]: 1 }],
    ['invalid policy options', { policy: { minLength: 0 } }],
  ])('registerAsync zeroes the pepper when the options have %s', async (_, extra) => {
    const secret = randomBytes(32);
    await expect(
      boot(
        PasswordModule.registerAsync({
          useFactory: () =>
            ({
              hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] },
              ...extra,
            }) as never,
        }),
      ),
    ).rejects.toThrow(/^invalid password (module|policy) options$/);
    expect(secret.every(b => b === 0)).toBe(true);
  });

  it('registerAsync zeroes a cross-realm (vm) Uint8Array pepper after boot', async () => {
    const secret = runInNewContext('new Uint8Array(32)') as Uint8Array;
    secret.set(randomBytes(32));
    expect(secret instanceof Uint8Array).toBe(false);
    const app = await boot(
      PasswordModule.registerAsync({
        useFactory: () => ({ hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] } }),
      }),
    );
    expect(Array.from(secret).every(b => b === 0)).toBe(true);
    const service = app.get(PasswordService);
    expect(await service.verify(await service.hash(PASSWORD), PASSWORD)).toBe(true);
    await app.close();
  });

  it('registerAsync with zeroSecrets: false never mutates the factory result', async () => {
    const secret = randomBytes(32);
    const original = Buffer.from(secret);
    const app = await boot(
      PasswordModule.registerAsync({
        zeroSecrets: false,
        useFactory: () => ({ hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] } }),
      }),
    );
    expect(secret.equals(original)).toBe(true);
    const service = app.get(PasswordService);
    expect(await service.verify(await service.hash(PASSWORD), PASSWORD)).toBe(true);
    await app.close();
  });

  it('registerAsync with zeroSecrets: false keeps the pepper when boot fails', async () => {
    const secret = randomBytes(32);
    const original = Buffer.from(secret);
    await expect(
      boot(
        PasswordModule.registerAsync({
          zeroSecrets: false,
          useFactory: () =>
            ({ hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] }, extra: 1 }) as never,
        }),
      ),
    ).rejects.toThrow(/^invalid password module options$/);
    expect(secret.equals(original)).toBe(true);
  });

  it('registerAsync with zeroSecrets: true zeroes like the default', async () => {
    const secret = randomBytes(32);
    const app = await boot(
      PasswordModule.registerAsync({
        zeroSecrets: true,
        useFactory: () => ({ hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] } }),
      }),
    );
    expect(secret.every(b => b === 0)).toBe(true);
    await app.close();
  });

  it('registerAsync rejects an unknown option without running the factory', async () => {
    let calls = 0;
    const typo = {
      zeroSecret: false,
      useFactory: () => {
        calls += 1;
        return { hasher: FAST };
      },
    };
    await expect(boot(PasswordModule.registerAsync(typo))).rejects.toThrow(/^invalid password module options$/);
    expect(calls).toBe(0);
  });

  it.each([null, 0, 'false', {}])(
    'registerAsync rejects a non-boolean zeroSecrets (%s) without running the factory',
    async zeroSecrets => {
      let calls = 0;
      await expect(
        boot(
          PasswordModule.registerAsync({
            zeroSecrets: zeroSecrets as never,
            useFactory: () => {
              calls += 1;
              return { hasher: FAST };
            },
          }),
        ),
      ).rejects.toThrow(/^invalid password module options$/);
      expect(calls).toBe(0);
    },
  );

  it('registerAsync zeroes the pepper even when boot fails', async () => {
    const secret = randomBytes(32);
    await expect(
      boot(
        PasswordModule.registerAsync({
          useFactory: () => ({
            hasher: { memoryKiB: 1, peppers: [{ id: 'p1', secret, current: true }] },
          }),
        }),
      ),
    ).rejects.toThrow(/^invalid password hasher options$/);
    expect(secret.every(b => b === 0)).toBe(true);
  });

  it('a pepper zeroed before the hasher copies it fails boot', async () => {
    await expect(
      boot(
        PasswordModule.registerAsync({
          useFactory: () => {
            const secret = randomBytes(32);
            try {
              return { hasher: { ...FAST, peppers: [{ id: 'p1', secret, current: true }] } };
            } finally {
              secret.fill(0);
            }
          },
        }),
      ),
    ).rejects.toThrow(/^invalid password hasher options$/);
  });

  const revoked = (): object => {
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    return proxy;
  };
  const throwingProto = (target: object = {}): object =>
    new Proxy(target, {
      getPrototypeOf() {
        throw new TypeError('trap');
      },
    });

  it.each([
    ['top-level options', () => revoked()],
    ['policy', () => ({ policy: revoked() })],
    ['breachCheck', () => ({ breachCheck: revoked() })],
    ['breachCheck (throwing getPrototypeOf)', () => ({ breachCheck: throwingProto() })],
  ])('a revoked Proxy or throwing trap as %s fails boot with the constant message', async (_, make) => {
    for (const mod of [
      PasswordModule.register(make() as never),
      PasswordModule.registerAsync({ useFactory: () => make() as never }),
    ]) {
      await expect(boot(mod)).rejects.toThrow(/^invalid password module options$/);
    }
  });

  it.each([
    ['top-level options', () => throwingProto({ hasher: FAST })],
    ['policy', () => ({ hasher: FAST, policy: throwingProto() })],
  ])('a throwing getPrototypeOf trap on %s is never read (boots)', async (_, make) => {
    const app = await boot(PasswordModule.register(make() as never));
    expect(app.get(PasswordService)).toBeInstanceOf(PasswordService);
    await app.close();
  });

  it('breachCheck whose getPrototypeOf flips after the first read is never silently disabled', async () => {
    let fetches = 0;
    const fetch = (async () => {
      fetches += 1;
      return new Response('', { status: 200 });
    }) as typeof globalThis.fetch;
    let protoReads = 0;
    const breachCheck = new Proxy(
      { fetch },
      {
        getPrototypeOf() {
          protoReads += 1;
          return protoReads === 1 ? Object.prototype : Array.prototype;
        },
      },
    );
    // resolvePasswordOptions reads the prototype exactly once (isPlainObject sees
    // Object.prototype) and hibpBreachChecker snapshots own options without asking again, so
    // boot succeeds with HIBP on and the flipped answer is never consulted.
    const app = await boot(PasswordModule.register({ hasher: FAST, breachCheck }));
    expect(protoReads).toBe(1);
    await app.get(PasswordService).check(PASSWORD);
    expect(fetches).toBe(1);
    expect(protoReads).toBe(1);
    await app.close();
  });

  it("invalid policy options fail boot with auth-password's message", async () => {
    await expect(boot(PasswordModule.register({ policy: { minLength: 0 } }))).rejects.toThrow(
      /^invalid password policy options$/,
    );
  });
});
