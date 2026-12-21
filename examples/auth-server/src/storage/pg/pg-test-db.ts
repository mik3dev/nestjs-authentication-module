import { randomBytes } from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, onTestFinished } from 'vitest';
import { migrate } from './migrate.js';

/**
 * Fresh schema per call (pool `search_path`), dropped after the test file. Needs DATABASE_URL.
 * `freshPool` must be called inside a test: its pool is ended when that test finishes, so a file
 * of contract tests never holds one idle pool per test against `max_connections`.
 */
export function usePgTestDb(): { freshPool: () => Promise<Pool>; freshUrl: () => Promise<string> } {
  const url = process.env.DATABASE_URL as string;
  const schemas: string[] = [];
  afterAll(async () => {
    const admin = new Pool({ connectionString: url });
    for (const schema of schemas) await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
    await admin.end();
  });
  const newSchema = async (): Promise<string> => {
    const schema = `t_${randomBytes(6).toString('hex')}`;
    const admin = new Pool({ connectionString: url });
    await admin.query(`CREATE SCHEMA "${schema}"`);
    await admin.end();
    schemas.push(schema);
    return schema;
  };
  return {
    freshPool: async () => {
      const pool = new Pool({ connectionString: url, options: `-c search_path=${await newSchema()}` });
      onTestFinished(() => pool.end());
      await migrate(pool);
      return pool;
    },
    /** A URL whose connections use a fresh (empty) schema; the app under test migrates it. */
    freshUrl: async () => {
      const copy = new URL(url);
      copy.searchParams.set('options', `-c search_path=${await newSchema()}`);
      return copy.toString();
    },
  };
}
