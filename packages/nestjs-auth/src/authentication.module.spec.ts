import { describe, it, expect, vi } from 'vitest';
import { Test } from '@nestjs/testing';
import { JwtService } from '@nestjs/jwt';
import { Injectable, Module } from '@nestjs/common';
import { AuthenticationModule } from './authentication.module';
import { AuthenticationService } from './authentication.service';
import { JwtStrategy } from './strategies/jwt.strategy';
import { RefreshStrategy } from './strategies/refresh.strategy';
import { JwksController } from './jwks.controller';
import { serverOptions } from './__fixtures__/keys';

describe('AuthenticationModule', () => {
  describe('register', () => {
    it('provides service, JwtService and strategies', async () => {
      const module = await Test.createTestingModule({
        imports: [AuthenticationModule.register(serverOptions)],
      }).compile();

      expect(module.get(AuthenticationService)).toBeInstanceOf(AuthenticationService);
      expect(module.get(JwtService)).toBeInstanceOf(JwtService);
      expect(module.get(JwtStrategy)).toBeInstanceOf(JwtStrategy);
      expect(module.get(RefreshStrategy)).toBeInstanceOf(RefreshStrategy);
    });

    it('signs tokens verifiable with the public key', async () => {
      const module = await Test.createTestingModule({
        imports: [AuthenticationModule.register(serverOptions)],
      }).compile();
      const token = await module.get(AuthenticationService).signAccessToken({ sub: 'u1' });
      const payload = await module.get(JwtService).verifyAsync(token, {
        publicKey: serverOptions.publicKey,
        algorithms: ['RS256'],
      });
      expect(payload).toMatchObject({ sub: 'u1', iss: 'test-issuer', aud: 'test-audience' });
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
  });

  describe('registerAsync', () => {
    it('calls the factory exactly once', async () => {
      const useFactory = vi.fn(() => serverOptions);
      await Test.createTestingModule({
        imports: [AuthenticationModule.registerAsync({ useFactory })],
      }).compile();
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

      const module = await Test.createTestingModule({
        imports: [
          AuthenticationModule.registerAsync({
            imports: [ConfigModule],
            inject: [ConfigService],
            useFactory: (config: ConfigService) => ({
              ...serverOptions,
              issuer: config.get('ISSUER'),
            }),
          }),
        ],
      }).compile();

      const token = await module.get(AuthenticationService).signAccessToken({ sub: 'u1' });
      const payload = module.get(JwtService).decode<{ iss: string }>(token);
      expect(payload.iss).toBe('from-config');
    });

    it('fails boot when the factory returns invalid options', async () => {
      await expect(
        Test.createTestingModule({
          imports: [
            AuthenticationModule.registerAsync({
              useFactory: () => ({ ...serverOptions, audience: '' }),
            }),
          ],
        }).compile(),
      ).rejects.toThrow('audience');
    });

    it('fails boot when the factory rejects', async () => {
      await expect(
        Test.createTestingModule({
          imports: [
            AuthenticationModule.registerAsync({
              useFactory: () => Promise.reject(new Error('secret manager down')),
            }),
          ],
        }).compile(),
      ).rejects.toThrow('secret manager down');
    });
  });
});
