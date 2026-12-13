import { describe, it, expect, vi } from 'vitest';
import { Test } from '@nestjs/testing';
import { Injectable, Module } from '@nestjs/common';
import { AuthenticationClientModule } from './authentication-client.module';
import { JwtClientStrategy } from './strategies/jwt-client.strategy';
import { JwtClientAuthGuard } from './guards';
import { clientOptions } from './__fixtures__/keys';

const jwksOptions = {
  jwksUrl: 'https://auth.example.com/.well-known/jwks.json',
  issuer: 'test-issuer',
  audience: 'test-audience',
};

describe('AuthenticationClientModule', () => {
  it.each([
    ['publicKey', clientOptions],
    ['jwksUrl', jwksOptions],
  ])('register with %s provides strategy and guard', async (_, options) => {
    const module = await Test.createTestingModule({
      imports: [AuthenticationClientModule.register(options)],
    }).compile();
    expect(module.get(JwtClientStrategy)).toBeInstanceOf(JwtClientStrategy);
    expect(module.get(JwtClientAuthGuard)).toBeInstanceOf(JwtClientAuthGuard);
  });

  it('register throws synchronously on invalid options', () => {
    expect(() =>
      AuthenticationClientModule.register({ ...jwksOptions, jwksUrl: 'http://x/jwks' }),
    ).toThrow(/https/);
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
    const module = await Test.createTestingModule({
      imports: [
        AuthenticationClientModule.registerAsync({
          imports: [ConfigModule],
          inject: [ConfigService],
          useFactory,
        }),
      ],
    }).compile();

    expect(useFactory).toHaveBeenCalledTimes(1);
    expect(module.get(JwtClientStrategy)).toBeInstanceOf(JwtClientStrategy);
  });

  it('registerAsync fails boot on invalid options', async () => {
    await expect(
      Test.createTestingModule({
        imports: [
          AuthenticationClientModule.registerAsync({
            useFactory: () => ({ ...jwksOptions, issuer: '' }),
          }),
        ],
      }).compile(),
    ).rejects.toThrow('issuer');
  });
});
