import { type DynamicModule, Module } from '@nestjs/common';
import { ThrottlerModule } from '@nestjs/throttler';
import type { Pool } from 'pg';
import {
  AuthenticationModule,
  fromBearerHeader,
  fromCookie,
  type JwtPayload,
  type RefreshTokenStore,
  type TokenRevocationStore,
} from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope, EnvelopeModule } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';
import { AdminController } from './admin/admin.controller.js';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { ACCOUNT_THROTTLER } from './auth/login-throttler.guard.js';
import { ACCESS_COOKIE, CookieController } from './auth/cookie.controller.js';
import { MeController } from './auth/me.controller.js';
import { DemoController } from './demo/demo.controller.js';
import type { AuthServerConfig } from './config.js';
import { KeysModule, SEALED_KEY_STORE } from './keys/keys.module.js';
import type { SealedKeyStore } from './keys/sealed-key-store.js';
import { REFRESH_TOKEN_STORE, REVOCATION_STORE } from './storage/tokens.js';
import { StorageModule } from './storage/storage.module.js';
import { UsersRepository } from './users/users.repository.js';

const PASSWORD_MAX_QUEUE = 32;

@Module({})
export class AppModule {
  /** `pool` (from `createPool`, when `config.databaseUrl` is set) selects the Postgres stores. */
  static forRoot(config: AuthServerConfig, pool?: Pool): DynamicModule {
    return {
      module: AppModule,
      imports: [
        StorageModule.forRoot(pool),
        KeysModule.forRoot(config),
        ThrottlerModule.forRoot({
          // No rate-limit headers anywhere: a per-IP and a per-account 429 must look the same, and
          // Remaining / Retry-After would tell a caller which budget they are spending.
          setHeaders: false,
          throttlers: [
            { name: 'default', ttl: config.loginLimit.ttlMs, limit: config.loginLimit.limit },
            // Applied only by LoginThrottlerGuard (per account); every plain ThrottlerGuard skips it.
            {
              name: ACCOUNT_THROTTLER,
              ttl: config.accountLoginLimit.ttlMs,
              limit: config.accountLoginLimit.limit,
              skipIf: () => true,
            },
          ],
        }),
        EnvelopeModule.registerAsync({
          // A copy: the module zeroes the factory result's key once the envelope has its own. That
          // only protects the envelope's buffer: config.kek (and process.env.KEK) stay in memory for
          // the whole process lifetime, so the KEK is as exposed as the process is.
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
              // Past this many waiters a request is a 503, not an ever-growing queue.
              maxQueue: PASSWORD_MAX_QUEUE,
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
          inject: [SEALED_KEY_STORE, REFRESH_TOKEN_STORE, REVOCATION_STORE, UsersRepository],
          useFactory: async (
            keyStore: SealedKeyStore,
            refreshTokenStore: RefreshTokenStore,
            revocationStore: TokenRevocationStore,
            users: UsersRepository,
          ) => ({
            keyStore,
            // Replaces the defaults: bearer for APIs, the cookie (CSRF-checked against the web origin).
            extractors: [fromBearerHeader, fromCookie(ACCESS_COOKIE, { allowedOrigins: [config.webOrigin] })],
            issuer: config.issuer,
            audience: config.audience,
            accessTokenExpiresIn: config.accessTtlSec,
            refreshTokenExpiresIn: config.refreshTtlSec,
            // Absolute cap (default 7 days): session data (roles, scopes) is frozen at login, and a
            // sliding refresh token used at least once per REFRESH_TTL_SEC would otherwise live forever.
            sessionMaxAge: config.sessionMaxAgeSec,
            refreshTokenStore,
            revocationStore,
            validateUser: async (payload: JwtPayload) => {
              const user = await users.findById(payload.sub);
              return user !== undefined && !user.banned;
            },
          }),
        }),
      ],
      controllers: [AuthController, CookieController, MeController, DemoController, AdminController],
      providers: [AuthService],
    };
  }
}
