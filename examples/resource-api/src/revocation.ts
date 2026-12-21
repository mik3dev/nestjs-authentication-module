import { Inject, Injectable, Logger, type OnApplicationShutdown } from '@nestjs/common';
import { Pool } from 'pg';

export const REVOCATION_POOL = Symbol('REVOCATION_POOL');
const UNAVAILABLE = 'revocation store unavailable';

/**
 * Opens the reader pool for the issuer's denylist. resource-api never migrates: the issuer owns the
 * schema and grants this role `SELECT` on `revoked_jtis` only. If the table cannot be read (missing
 * schema, wrong role, no database) boot fails closed with a constant error and the pool is ended.
 */
export async function openRevocationPool(url: string): Promise<Pool> {
  const pool = new Pool({ connectionString: url });
  // An idle client error must not crash the process; constant message, no details.
  pool.on('error', () => new Logger('Postgres').warn('Postgres idle client error'));
  try {
    await pool.query('SELECT 1 FROM revoked_jtis LIMIT 0');
  } catch {
    await pool.end().catch(() => undefined);
    throw new Error(UNAVAILABLE);
  }
  return pool;
}

/** Ends the reader pool when the app closes (shutdown hooks on SIGTERM, or `app.close()`). */
@Injectable()
export class RevocationPoolCloser implements OnApplicationShutdown {
  constructor(@Inject(REVOCATION_POOL) private readonly pool: Pool) {}

  async onApplicationShutdown(): Promise<void> {
    await this.pool.end();
  }
}
