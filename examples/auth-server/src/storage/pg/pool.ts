import { Logger } from '@nestjs/common';
import { Pool } from 'pg';
import { migrate, type MigrateOptions } from './migrate.js';

/**
 * One pool per app, migrated before anything uses it (so tables exist before seeding). On a
 * migration failure the pool is ended here; once returned, its owner ends it.
 */
export async function createPool(databaseUrl: string, options: MigrateOptions = {}): Promise<Pool> {
  const pool = new Pool({ connectionString: databaseUrl });
  // An idle client error must not crash the process; constant message, no details.
  pool.on('error', () => new Logger('Postgres').warn('Postgres idle client error'));
  try {
    await migrate(pool, options);
  } catch (error) {
    await pool.end();
    throw error;
  }
  return pool;
}
