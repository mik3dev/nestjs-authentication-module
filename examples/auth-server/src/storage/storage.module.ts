import { type DynamicModule, Inject, Logger, Module, type OnApplicationShutdown, Optional } from '@nestjs/common';
import { MemoryRefreshTokenStore, MemoryTokenRevocationStore } from '@mik3dev/nestjs-auth';
import { Pool } from 'pg';
import type { AuthServerConfig } from '../config.js';
import { MemoryUsersRepository } from '../users/memory-users.repository.js';
import { UsersRepository } from '../users/users.repository.js';
import { migrate } from './pg/migrate.js';
import { PgRefreshTokenStore } from './pg/pg-refresh-token.store.js';
import { PgTokenRevocationStore } from './pg/pg-token-revocation.store.js';
import { PgUsersRepository } from './pg/pg-users.repository.js';
import { PG_POOL, REFRESH_TOKEN_STORE, REVOCATION_STORE } from './tokens.js';

/** One pool per app, migrated before anything uses it (so tables exist before seeding). */
async function createPool(databaseUrl: string): Promise<Pool> {
  const pool = new Pool({ connectionString: databaseUrl });
  // An idle client error must not crash the process; constant message, no details.
  pool.on('error', () => new Logger('Postgres').warn('Postgres idle client error'));
  try {
    await migrate(pool);
  } catch (error) {
    await pool.end();
    throw error;
  }
  return pool;
}

@Module({})
export class StorageModule implements OnApplicationShutdown {
  constructor(@Optional() @Inject(PG_POOL) private readonly pool?: Pool) {}

  async onApplicationShutdown(): Promise<void> {
    await this.pool?.end();
  }

  /** Memory by default; Postgres (users, refresh tokens, revocation) when `databaseUrl` is set. */
  static forRoot(config: AuthServerConfig): DynamicModule {
    const databaseUrl = config.databaseUrl;
    const providers =
      databaseUrl === undefined
        ? [
            { provide: UsersRepository, useClass: MemoryUsersRepository },
            { provide: REFRESH_TOKEN_STORE, useFactory: () => new MemoryRefreshTokenStore() },
            { provide: REVOCATION_STORE, useFactory: () => new MemoryTokenRevocationStore() },
          ]
        : [
            { provide: PG_POOL, useFactory: () => createPool(databaseUrl) },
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
