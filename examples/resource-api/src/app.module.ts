import { type DynamicModule, Module } from '@nestjs/common';
import { AuthenticationClientModule, type TokenRevocationStore } from '@mik3dev/nestjs-auth';
import { PgTokenRevocationStore } from 'auth-server/storage/pg-revocation';
import type { Pool } from 'pg';
import type { ResourceApiConfig } from './config.js';
import { EventsGateway } from './events/events.gateway.js';
import { NotesController } from './notes/notes.controller.js';
import { REVOCATION_POOL, RevocationPoolCloser } from './revocation.js';

export type AppModuleOptions = {
  /** A denylist store (tests); wins over `pool`. */
  revocationStore?: TokenRevocationStore;
  /** The reader pool from `openRevocationPool`: the app reads the issuer's denylist and ends the pool on close. */
  pool?: Pool;
};

@Module({})
export class AppModule {
  static forRoot(config: ResourceApiConfig, options: AppModuleOptions = {}): DynamicModule {
    const { pool } = options;
    const revocationStore = options.revocationStore ?? (pool && new PgTokenRevocationStore(pool));
    return {
      module: AppModule,
      imports: [
        AuthenticationClientModule.registerAsync({
          useFactory: () => ({
            jwksUrl: config.jwksUrl,
            // http JWKS only under the explicit dev flag (config already enforces https otherwise).
            allowInsecureJwksUrl: config.devInsecureJwks,
            issuer: config.issuer,
            audience: config.audience,
            ...(revocationStore === undefined ? {} : { revocationStore }),
          }),
        }),
      ],
      controllers: [NotesController],
      providers: [
        EventsGateway,
        ...(pool === undefined ? [] : [{ provide: REVOCATION_POOL, useValue: pool }, RevocationPoolCloser]),
      ],
    };
  }
}
