import { type DynamicModule, Module } from '@nestjs/common';
import { ThrottlerModule } from '@nestjs/throttler';
import {
  AuthenticationModule,
  type RefreshTokenStore,
  type TokenRevocationStore,
} from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope, EnvelopeModule } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { MeController } from './auth/me.controller.js';
import type { AuthServerConfig } from './config.js';
import { SealedKeyStore } from './keys/sealed-key-store.js';
import { REFRESH_TOKEN_STORE, REVOCATION_STORE } from './storage/tokens.js';
import { StorageModule } from './storage/storage.module.js';
import { UsersRepository } from './users/users.repository.js';

@Module({})
export class AppModule {
  static forRoot(config: AuthServerConfig): DynamicModule {
    return {
      module: AppModule,
      imports: [
        StorageModule.forRoot(config),
        ThrottlerModule.forRoot([
          { name: 'default', ttl: config.loginLimit.ttlMs, limit: config.loginLimit.limit },
        ]),
        EnvelopeModule.registerAsync({
          // A copy: the module zeroes the factory result's key once the envelope has its own.
          useFactory: () => ({
            keks: [{ id: config.kekId, mode: 'aes-kw' as const, key: Buffer.from(config.kek), current: true }],
          }),
        }),
        PasswordModule.registerAsync({
          inject: [ENVELOPE],
          // The opened pepper is returned as is: the module zeroes it after the hasher copies it.
          useFactory: async (envelope: Envelope) => ({
            hasher: {
              passes: 3,
              peppers: [
                {
                  id: config.sealedPepper.id,
                  secret: await envelope.open(config.sealedPepper.sealed, `boot:password-pepper:${config.sealedPepper.id}`),
                  current: true,
                },
              ],
            },
            breachCheck: config.hibp ? {} : (false as const),
          }),
        }),
        AuthenticationModule.registerAsync({
          inject: [ENVELOPE, REFRESH_TOKEN_STORE, REVOCATION_STORE, UsersRepository],
          useFactory: async (
            envelope: Envelope,
            refreshTokenStore: RefreshTokenStore,
            revocationStore: TokenRevocationStore,
            users: UsersRepository,
          ) => ({
            keyStore: await SealedKeyStore.open(envelope, config.sealedSigningKeys, {
              retireAfterMs: (config.accessTtlSec + 300) * 1000,
            }),
            issuer: config.issuer,
            audience: config.audience,
            accessTokenExpiresIn: config.accessTtlSec,
            refreshTokenExpiresIn: config.refreshTtlSec,
            refreshTokenStore,
            revocationStore,
            validateUser: async (payload: { sub?: string }) => {
              const user = payload.sub ? await users.findById(payload.sub) : undefined;
              return user !== undefined && !user.banned;
            },
          }),
        }),
      ],
      controllers: [AuthController, MeController],
      providers: [AuthService],
    };
  }
}
