import { describe, expect, it } from 'vitest';
import { Test } from '@nestjs/testing';
import { Injectable, Module, type DynamicModule } from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
import { generateKek, type Envelope, type KekInput } from '@mik3dev/auth-envelope';
import { envelopeSupported } from '../__fixtures__/envelope';
import { ENVELOPE, EnvelopeModule, InjectEnvelope } from './index';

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

  it('does not expose the options through the container', async () => {
    const module = await Test.createTestingModule({
      imports: [EnvelopeModule.register({ keks: [aesKek()] })],
    }).compile();
    const envelopeModule = [...module.get(ModulesContainer).values()].find(
      m => m.metatype === EnvelopeModule,
    );
    expect([...(envelopeModule?.exports ?? [])]).toEqual([ENVELOPE]);
    await module.close();
  });
});
