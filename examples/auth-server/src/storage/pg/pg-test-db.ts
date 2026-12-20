import { randomBytes } from 'node:crypto';
import { Pool } from 'pg';
import { afterAll } from 'vitest';
import { migrate } from './migrate.js';

/** Fresh schema per call (pool `search_path`), dropped after the test file. Needs DATABASE_URL. */
export function usePgTestDb(): () => Promise<Pool> {
  const url = process.env.DATABASE_URL as string;
  const pools: Pool[] = [];
  const schemas: string[] = [];
  afterAll(async () => {
    await Promise.all(pools.map((pool) => pool.end()));
    const admin = new Pool({ connectionString: url });
    for (const schema of schemas) await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
    await admin.end();
  });
  return async () => {
    const schema = `t_${randomBytes(6).toString('hex')}`;
    const admin = new Pool({ connectionString: url });
    await admin.query(`CREATE SCHEMA "${schema}"`);
    await admin.end();
    schemas.push(schema);
    const pool = new Pool({ connectionString: url, options: `-c search_path=${schema}` });
    pools.push(pool);
    await migrate(pool);
    return pool;
  };
}
