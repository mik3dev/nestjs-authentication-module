import { afterEach, describe, expect, it, vi } from 'vitest';
import { Logger, Module, type DynamicModule, type INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { KekInput } from '@mik3dev/auth-envelope';
import { argon2Supported } from './__fixtures__/argon2';
import { envelopeSupported } from './__fixtures__/envelope';
import { ed25519Pair } from './__fixtures__/keys';
import { AuthenticationClientModule } from './authentication-client.module';
import { AuthenticationModule } from './authentication.module';
import { fromCookie } from './verification/extractors';
import { EnvelopeModule } from './envelope';
import { PasswordModule } from './password';

const pair = ed25519Pair();
const issuer = {
  issuer: 'iss',
  audience: 'api',
  accessTokenExpiresIn: '5m',
  refreshTokenExpiresIn: '1d',
  keys: [{ alg: 'Ed25519' as const, ...pair }],
};
const client = {
  issuer: 'iss',
  audience: 'api',
  keys: [{ alg: 'Ed25519' as const, publicKey: pair.publicKey }],
};
const kek = (): KekInput => ({
  id: 'k1',
  mode: 'aes-kw',
  key: new Uint8Array(32).fill(7),
  current: true,
});

/**
 * Each factory returns a new registration that the deep-hash serialization cannot tell from the
 * previous one: the difference (if any) lives in a closure.
 */
const CASES: Array<[string, boolean, () => DynamicModule]> = [
  ['AuthenticationModule.register', true, () => AuthenticationModule.register({ ...issuer })],
  [
    'AuthenticationModule.register (extractors differ)',
    true,
    (() => {
      let n = 0;
      return () =>
        AuthenticationModule.register({ ...issuer, extractors: [fromCookie(`at${n++ % 2}`)] });
    })(),
  ],
  [
    'AuthenticationModule.registerAsync',
    true,
    () => AuthenticationModule.registerAsync({ useFactory: () => issuer }),
  ],
  [
    'AuthenticationClientModule.register',
    true,
    () => AuthenticationClientModule.register({ ...client }),
  ],
  [
    'AuthenticationClientModule.registerAsync',
    true,
    () => AuthenticationClientModule.registerAsync({ useFactory: () => client }),
  ],
  [
    'EnvelopeModule.register',
    envelopeSupported(),
    () => EnvelopeModule.register({ keks: [kek()] }),
  ],
  [
    'EnvelopeModule.registerAsync',
    envelopeSupported(),
    () => EnvelopeModule.registerAsync({ useFactory: () => ({ keks: [kek()] }) }),
  ],
  ['PasswordModule.register', argon2Supported(), () => PasswordModule.register()],
  [
    'PasswordModule.registerAsync',
    argon2Supported(),
    () => PasswordModule.registerAsync({ useFactory: () => ({}) }),
  ],
];

let app: INestApplication | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
  vi.restoreAllMocks();
});

async function boot(
  imports: DynamicModule[],
  moduleIdGeneratorAlgorithm: 'reference' | 'deep-hash',
): Promise<void> {
  vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
  @Module({ imports: [imports[1]!] })
  class Feature {}
  @Module({ imports: [imports[0]!, Feature] })
  class Root {}
  app = await NestFactory.create(Root, {
    moduleIdGeneratorAlgorithm,
    logger: false,
    abortOnError: false,
  });
  await app.init();
}

describe.each(['reference', 'deep-hash'] as const)('registration with %s module ids', algorithm => {
  describe.each(CASES)('%s', (_, supported, register) => {
    it.skipIf(!supported)('fails boot when registered twice', async () => {
      await expect(boot([register(), register()], algorithm)).rejects.toThrow(
        /is registered more than once/,
      );
    });

    it.skipIf(!supported)('boots when one dynamic module is imported twice', async () => {
      const dynamic = register();
      await expect(boot([dynamic, dynamic], algorithm)).resolves.toBeUndefined();
    });
  });
});
