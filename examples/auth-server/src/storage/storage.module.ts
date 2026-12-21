import { type DynamicModule, Inject, Module, type OnApplicationShutdown, Optional } from '@nestjs/common';
import { MemoryRefreshTokenStore, MemoryTokenRevocationStore } from '@mik3dev/nestjs-auth';
import type { Pool } from 'pg';
import { MemoryUsersRepository } from '../users/memory-users.repository.js';
import { UsersRepository } from '../users/users.repository.js';
import { PgRefreshTokenStore } from './pg/pg-refresh-token.store.js';
import { PgTokenRevocationStore } from './pg/pg-token-revocation.store.js';
import { PgUsersRepository } from './pg/pg-users.repository.js';
import { PG_POOL, REFRESH_TOKEN_STORE, REVOCATION_STORE } from './tokens.js';

@Module({})
export class StorageModule implements OnApplicationShutdown {
  constructor(@Optional() @Inject(PG_POOL) private readonly pool?: Pool) {}

  /** The module owns the pool it was given: it is ended when the app closes (shutdown hooks). */
  async onApplicationShutdown(): Promise<void> {
    await this.pool?.end();
  }

  /**
   * Memory by default; Postgres (users, refresh tokens, revocation) with a pool from `createPool`.
   * The caller creates the pool before the app so it can end it if the app never boots.
   */
  static forRoot(pool?: Pool): DynamicModule {
    const providers =
      pool === undefined
        ? [
            { provide: UsersRepository, useClass: MemoryUsersRepository },
            { provide: REFRESH_TOKEN_STORE, useFactory: () => new MemoryRefreshTokenStore() },
            { provide: REVOCATION_STORE, useFactory: () => new MemoryTokenRevocationStore() },
          ]
        : [
            { provide: PG_POOL, useValue: pool },
            { provide: UsersRepository, inject: [PG_POOL], useFactory: (pool: Pool) => new PgUsersRepository(pool) },
            { provide: REFRESH_TOKEN_STORE, inject: [PG_POOL], useFactory: (pool: Pool) => new PgRefreshTokenStore(pool) },
            { provide: REVOCATION_STORE, inject: [PG_POOL], useFactory: (pool: Pool) => new PgTokenRevocationStore(pool) },
          ];
    return {
      module: StorageModule,
      global: true,
      providers,
      exports: providers.filter((p) => p.provide !== PG_POOL).map((p) => p.provide),
    };
  }
}
