import { runInNewContext } from 'node:vm';
import { describe, expect, it } from 'vitest';
import { Test } from '@nestjs/testing';
import { Injectable, Module, type DynamicModule, type INestApplication } from '@nestjs/common';
import { ModuleRef, ModulesContainer } from '@nestjs/core';
import { generateKek, type Envelope, type KekInput } from '@mik3dev/auth-envelope';
import { envelopeSupported } from '../__fixtures__/envelope';
import { EnvelopeError as PackageEnvelopeError } from '@mik3dev/auth-envelope';
import { ENVELOPE, EnvelopeError, EnvelopeModule, InjectEnvelope } from './index';

const CONTEXT = 'test:value';
const aesKek = (id = 'k1'): KekInput => ({
  id,
  mode: 'aes-kw',
  key: generateKek('aes-kw').key,
  current: true,
});

const boot = async (...imports: DynamicModule[]) => {
  const module = await Test.createTestingModule({ imports }).compile();
  const app = module.createNestApplication();
  await app.init();
  return app;
};

describe.skipIf(!envelopeSupported())('EnvelopeModule', () => {
  it('register provides a working Envelope under ENVELOPE', async () => {
    const app = await boot(EnvelopeModule.register({ keks: [aesKek()] }));
    const envelope = app.get<Envelope>(ENVELOPE);
    const sealed = await envelope.seal('secret', CONTEXT);
    expect((await envelope.open(sealed, CONTEXT)).toString('utf8')).toBe('secret');
    expect(Object.isFrozen(envelope)).toBe(true);
    await app.close();
  });

  it('/envelope re-exports EnvelopeError (the open failure class)', async () => {
    expect(EnvelopeError).toBe(PackageEnvelopeError);
    const app = await boot(EnvelopeModule.register({ keks: [aesKek()] }));
    const error = await app
      .get<Envelope>(ENVELOPE)
      .open('v1.garbage', CONTEXT)
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(EnvelopeError);
    await app.close();
  });

  it('registerAsync injects a config provider and runs the factory once', async () => {
    const CONFIG = Symbol('CONFIG');
    const kek = aesKek();
    @Module({ providers: [{ provide: CONFIG, useValue: kek }], exports: [CONFIG] })
    class ConfigModule {}
    let calls = 0;
    const app = await boot(
      EnvelopeModule.registerAsync({
        imports: [ConfigModule],
        inject: [CONFIG],
        useFactory: (k: typeof kek) => {
          calls += 1;
          return { keks: [k] };
        },
      }),
    );
    const envelope = app.get<Envelope>(ENVELOPE);
    const sealed = await envelope.seal('v', CONTEXT);
    expect((await envelope.open(sealed, CONTEXT)).toString()).toBe('v');
    expect(calls).toBe(1);
    await app.close();
  });

  it.each([null, undefined, 'keks', 42])(
    'registerAsync rejects a non-object factory result (%s)',
    async value => {
      await expect(
        boot(EnvelopeModule.registerAsync({ useFactory: () => value as never })),
      ).rejects.toThrow(/^invalid envelope options$/);
    },
  );

  it('registerAsync register and registerAsync reject a revoked Proxy with the constant message', async () => {
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    for (const mod of [
      EnvelopeModule.registerAsync({ useFactory: () => proxy as never }),
      EnvelopeModule.register(proxy as never),
    ]) {
      await expect(boot(mod)).rejects.toThrow(/^invalid envelope options$/);
    }
  });

  it('registerAsync propagates a throwing factory', async () => {
    await expect(
      boot(
        EnvelopeModule.registerAsync({
          useFactory: () => {
            throw new Error('config unavailable');
          },
        }),
      ),
    ).rejects.toThrow('config unavailable');
  });

  it('invalid KEKs fail boot with the constant message and no key bytes', async () => {
    const key = Buffer.alloc(16, 7).toString('base64url');
    const error = await boot(
      EnvelopeModule.register({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] }),
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toBe('invalid envelope options');
    expect(String((error as Error).stack)).not.toContain(key);
  });

  it('fails boot when registered twice in one app', async () => {
    @Module({ imports: [EnvelopeModule.register({ keks: [aesKek()] })] })
    class Feature {}
    await expect(
      Test.createTestingModule({
        imports: [EnvelopeModule.register({ keks: [aesKek()] }), Feature],
      })
        .compile()
        .then(m => m.createNestApplication().init()),
    ).rejects.toThrow(
      'EnvelopeModule is registered more than once in this application; register it once (it is global)',
    );
  });

  it('two apps in one process keep their own envelopes', async () => {
    const a = await boot(EnvelopeModule.register({ keks: [aesKek('a')] }));
    const b = await boot(EnvelopeModule.register({ keks: [aesKek('a')] }));
    const ea = a.get<Envelope>(ENVELOPE);
    const eb = b.get<Envelope>(ENVELOPE);
    const sa = await ea.seal('a', CONTEXT);
    const sb = await eb.seal('b', CONTEXT);
    expect((await ea.open(sa, CONTEXT)).toString()).toBe('a');
    expect((await eb.open(sb, CONTEXT)).toString()).toBe('b');
    await expect(ea.open(sb, CONTEXT)).rejects.toThrow('envelope open failed');
    await expect(eb.open(sa, CONTEXT)).rejects.toThrow('envelope open failed');
    await a.close();
    await b.close();
  });

  it('@InjectEnvelope() resolves the same instance as ENVELOPE', async () => {
    @Injectable()
    class Consumer {
      constructor(@InjectEnvelope() readonly envelope: Envelope) {}
    }
    @Module({ providers: [Consumer] })
    class Feature {}
    const module = await Test.createTestingModule({
      imports: [EnvelopeModule.register({ keks: [aesKek()] }), Feature],
    }).compile();
    expect(module.get(Consumer).envelope).toBe(module.get(ENVELOPE));
    await module.close();
  });

  const bytesOf = (b64: string): Buffer => Buffer.from(b64, 'base64url');

  it('registerAsync zeroes Uint8Array KEK key / secretKey bytes after boot, never publicKey', async () => {
    const aesKey = new Uint8Array(bytesOf(generateKek('aes-kw').key));
    const xw = generateKek('xwing');
    const seed = bytesOf(xw.secretKey);
    const sealOnly = generateKek('xwing');
    const publicKey = bytesOf(sealOnly.publicKey);
    const publicCopy = Buffer.from(publicKey);
    const app = await boot(
      EnvelopeModule.registerAsync({
        useFactory: async () => ({
          keks: [
            { id: 'a', mode: 'aes-kw', key: aesKey, current: true },
            { id: 'x', mode: 'xwing', secretKey: seed },
            { id: 's', mode: 'xwing', publicKey },
          ],
        }),
      }),
    );
    expect(aesKey.every(b => b === 0)).toBe(true);
    expect(seed.every(b => b === 0)).toBe(true);
    expect(publicKey.equals(publicCopy)).toBe(true);
    const envelope = app.get<Envelope>(ENVELOPE);
    const sealed = await envelope.seal('still works', CONTEXT);
    expect((await envelope.open(sealed, CONTEXT)).toString()).toBe('still works');
    await app.close();
  });

  it('registerAsync zeroes the returned KEK buffer (the same object) after boot', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    const app = await boot(
      EnvelopeModule.registerAsync({
        useFactory: () => ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] }),
      }),
    );
    expect(key.every(b => b === 0)).toBe(true);
    const envelope = app.get<Envelope>(ENVELOPE);
    const sealed = await envelope.seal('v', CONTEXT);
    expect((await envelope.open(sealed, CONTEXT)).toString()).toBe('v');
    await app.close();
  });

  it('registerAsync zeroes the KEK bytes even when boot fails', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    await expect(
      boot(
        EnvelopeModule.registerAsync({
          useFactory: () =>
            ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }], extra: 1 }) as never,
        }),
      ),
    ).rejects.toThrow(/^invalid envelope options$/);
    expect(key.every(b => b === 0)).toBe(true);
  });

  it('registerAsync zeroes the valid entries of a keks list with a non-object entry', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    for (const keks of ['keks', [null, { id: 'k1', mode: 'aes-kw', key, current: true }]]) {
      await expect(
        boot(EnvelopeModule.registerAsync({ useFactory: () => ({ keks }) as never })),
      ).rejects.toThrow(/^invalid envelope options$/);
    }
    expect(key.every(b => b === 0)).toBe(true);
  });

  it('registerAsync zeroes a cross-realm (vm) Uint8Array KEK after boot', async () => {
    const key = runInNewContext('new Uint8Array(32)') as Uint8Array;
    key.set(bytesOf(generateKek('aes-kw').key));
    expect(key instanceof Uint8Array).toBe(false);
    const app = await boot(
      EnvelopeModule.registerAsync({
        useFactory: () => ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] }),
      }),
    );
    expect(Array.from(key).every(b => b === 0)).toBe(true);
    const envelope = app.get<Envelope>(ENVELOPE);
    const sealed = await envelope.seal('v', CONTEXT);
    expect((await envelope.open(sealed, CONTEXT)).toString()).toBe('v');
    await app.close();
  });

  it('zeroing uses the fill captured at load, not a replaced Uint8Array.prototype.fill', async () => {
    const key = new Uint8Array(bytesOf(generateKek('aes-kw').key));
    const fill = Uint8Array.prototype.fill;
    const app = await boot(
      EnvelopeModule.registerAsync({
        useFactory: () => {
          // Replaced after load, while the factory runs; restored once boot has finished.
          Uint8Array.prototype.fill = function (this: Uint8Array) {
            return this;
          } as typeof fill;
          return { keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] };
        },
      }),
    ).finally(() => {
      Uint8Array.prototype.fill = fill;
    });
    expect(key.every(b => b === 0)).toBe(true);
    await app.close();
  });

  it('registerAsync with zeroSecrets: false never mutates the factory result', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    const copy = Buffer.from(key);
    const app = await boot(
      EnvelopeModule.registerAsync({
        zeroSecrets: false,
        useFactory: () => ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] }),
      }),
    );
    expect(key.equals(copy)).toBe(true);
    const envelope = app.get<Envelope>(ENVELOPE);
    const sealed = await envelope.seal('v', CONTEXT);
    expect((await envelope.open(sealed, CONTEXT)).toString()).toBe('v');
    await app.close();
  });

  it('registerAsync with zeroSecrets: false keeps the KEK bytes when boot fails', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    const copy = Buffer.from(key);
    await expect(
      boot(
        EnvelopeModule.registerAsync({
          zeroSecrets: false,
          useFactory: () =>
            ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }], extra: 1 }) as never,
        }),
      ),
    ).rejects.toThrow(/^invalid envelope options$/);
    expect(key.equals(copy)).toBe(true);
  });

  it('registerAsync with zeroSecrets: true zeroes like the default', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    const app = await boot(
      EnvelopeModule.registerAsync({
        zeroSecrets: true,
        useFactory: () => ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] }),
      }),
    );
    expect(key.every(b => b === 0)).toBe(true);
    await app.close();
  });

  it('registerAsync rejects an unknown option without running the factory', async () => {
    let calls = 0;
    const typo = {
      zeroSecret: false,
      useFactory: () => {
        calls += 1;
        return { keks: [aesKek()] };
      },
    };
    await expect(boot(EnvelopeModule.registerAsync(typo))).rejects.toThrow(/^invalid envelope options$/);
    expect(calls).toBe(0);
  });

  it.each([null, 0, 'false', {}])(
    'registerAsync rejects a non-boolean zeroSecrets (%s) without running the factory',
    async zeroSecrets => {
      let calls = 0;
      await expect(
        boot(
          EnvelopeModule.registerAsync({
            zeroSecrets: zeroSecrets as never,
            useFactory: () => {
              calls += 1;
              return { keks: [aesKek()] };
            },
          }),
        ),
      ).rejects.toThrow(/^invalid envelope options$/);
      expect(calls).toBe(0);
    },
  );

  it('zeroing does not use the keks array iterator (own throwing Symbol.iterator)', async () => {
    const key = new Uint8Array(bytesOf(generateKek('aes-kw').key));
    const keks = [{ id: 'k1', mode: 'aes-kw', key, current: true }];
    Object.defineProperty(keks, Symbol.iterator, {
      value() {
        throw new Error('iterator detail');
      },
    });
    await boot(EnvelopeModule.registerAsync({ useFactory: () => ({ keks }) as never }))
      .then(app => app.close())
      .catch(() => undefined);
    expect(key.every(b => b === 0)).toBe(true);
  });

  it('register never mutates the KEK bytes', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    const copy = Buffer.from(key);
    const app = await boot(
      EnvelopeModule.register({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] }),
    );
    expect(key.equals(copy)).toBe(true);
    await app.close();
  });

  it('zeroing survives a throwing getter on the factory result', async () => {
    const key = bytesOf(generateKek('aes-kw').key);
    let reads = 0;
    const options = {
      get keks() {
        reads += 1;
        if (reads > 1) throw new Error('getter detail');
        return [{ id: 'k1', mode: 'aes-kw', key, current: true }];
      },
    };
    const copy = Buffer.from(key);
    const app = await boot(EnvelopeModule.registerAsync({ useFactory: () => options as never }));
    expect(app.get(ENVELOPE)).toBeDefined();
    // Documented limit: the zeroing re-read threw, so the key it could not reach is not zeroed.
    expect(reads).toBe(2);
    expect(key.equals(copy)).toBe(true);
    await app.close();
  });

  /** Every provider instance of the EnvelopeModule's own Nest module, after boot. */
  const envelopeProviders = (app: INestApplication) => {
    const envelopeModule = [...app.get(ModulesContainer).values()].find(
      m => m.metatype === EnvelopeModule,
    );
    expect(envelopeModule).toBeDefined();
    return [...envelopeModule!.providers.entries()].map(([token, wrapper]) => ({
      token,
      instance: wrapper.instance as unknown,
    }));
  };

  /** True when `value` is `target` or holds it (or the key string) in own properties, depth-limited. */
  const holds = (value: unknown, target: object, key: string, depth = 4): boolean => {
    if (value === target) return true;
    if (typeof value === 'string') return value.includes(key);
    if (depth === 0 || typeof value !== 'object' || value === null) return false;
    return Reflect.ownKeys(value).some(k => {
      const d = Object.getOwnPropertyDescriptor(value, k);
      return d !== undefined && 'value' in d && holds(d.value, target, key, depth - 1);
    });
  };

  it.each(['register', 'registerAsync'] as const)(
    'keeps only the Envelope in DI, never the options (%s)',
    async mode => {
      const kek = aesKek();
      const options = { keks: [kek] };
      const app = await boot(
        mode === 'register'
          ? EnvelopeModule.register(options)
          : EnvelopeModule.registerAsync({ useFactory: () => options }),
      );
      const envelope = app.get(ENVELOPE);
      const providers = envelopeProviders(app);
      const own = providers.filter(p => typeof p.token === 'symbol');
      expect(own.map(p => p.token)).toEqual([ENVELOPE]);
      const key = (kek as { key: string }).key;
      for (const { token, instance } of providers) {
        if (token === ModuleRef || token === ModulesContainer) continue; // Nest internals
        expect(instance === envelope || !holds(instance, options, key)).toBe(true);
      }
      expect(providers.some(p => p.instance === options)).toBe(false);
      expect(
        [...app.get(ModulesContainer).values()].find(m => m.metatype === EnvelopeModule)?.exports,
      ).toEqual(new Set([ENVELOPE]));
      await app.close();
    },
  );
});
