import { afterEach, describe, it, expect, vi } from 'vitest';
import { Test } from '@nestjs/testing';
import { Injectable, Logger, Module, UnauthorizedException } from '@nestjs/common';
import { KeyError } from '@mik3dev/auth-crypto';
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
    switchToHttp: () => ({ getRequest: () => req }),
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

  it('an unreachable JWKS fails closed (401) without logging the token', async () => {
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
    ).rejects.toBeInstanceOf(UnauthorizedException);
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
    ).rejects.toBeInstanceOf(UnauthorizedException);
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
