import { readFile } from 'node:fs/promises';
import type { Pool } from 'pg';

// schema.sql sits next to this file (copied into dist by the build script).
const SCHEMA = new URL('./schema.sql', import.meta.url);
// Serializes concurrent boots (auth-server + resource-api) so CREATE TABLE IF NOT EXISTS cannot race.
const LOCK_KEY = 7_740_001;

/** Applies schema.sql in one transaction. Idempotent. */
export async function migrate(pool: Pool): Promise<void> {
  const sql = await readFile(SCHEMA, 'utf8');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [LOCK_KEY]);
    await client.query(sql);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}
