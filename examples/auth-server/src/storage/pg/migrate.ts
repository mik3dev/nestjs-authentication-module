import { readFile } from 'node:fs/promises';
import { escapeIdentifier, escapeLiteral, type Pool, type PoolClient } from 'pg';

// schema.sql sits next to this file (copied into dist by the build script).
const SCHEMA = new URL('./schema.sql', import.meta.url);
// Serializes concurrent issuer boots so CREATE TABLE IF NOT EXISTS (and CREATE ROLE) cannot race.
const LOCK_KEY = 7_740_001;
const INVALID_ROLE = 'invalid resource-api role';

export type ReaderRole = { name: string; password?: string };
export type MigrateOptions = {
  /** resource-api's least-privilege role: created when missing (needs `password`), then granted. */
  readerRole?: ReaderRole;
};

/**
 * resource-api only reads the denylist: `USAGE` on this schema and `SELECT` on `revoked_jtis`,
 * every other privilege on the issuer's tables revoked. A superuser (or the issuer's own role)
 * is refused. An existing role keeps its password (rotate it out of band).
 */
async function grantReaderRole(client: PoolClient, role: ReaderRole): Promise<void> {
  const { rows } = await client.query<{ is_super: boolean; is_current: boolean }>(
    'SELECT rolsuper AS is_super, rolname = current_user AS is_current FROM pg_roles WHERE rolname = $1',
    [role.name],
  );
  const existing = rows[0];
  if (existing ? existing.is_super || existing.is_current : role.password === undefined) throw new Error(INVALID_ROLE);
  const name = escapeIdentifier(role.name);
  if (!existing) {
    // DDL takes no bind parameters: the password is a quoted literal (never logged by this app).
    await client.query(
      `CREATE ROLE ${name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD ${escapeLiteral(role.password as string)}`,
    );
  }
  const { rows: schema } = await client.query<{ name: string }>('SELECT current_schema() AS name');
  await client.query(`REVOKE ALL ON users, refresh_tokens, revoked_families, revoked_jtis FROM ${name}`);
  await client.query(`GRANT USAGE ON SCHEMA ${escapeIdentifier(schema[0]!.name)} TO ${name}`);
  await client.query(`GRANT SELECT ON revoked_jtis TO ${name}`);
}

/** Applies schema.sql (and the optional reader role) in one transaction. Idempotent. */
export async function migrate(pool: Pool, options: MigrateOptions = {}): Promise<void> {
  const sql = await readFile(SCHEMA, 'utf8');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [LOCK_KEY]);
    await client.query(sql);
    if (options.readerRole !== undefined) await grantReaderRole(client, options.readerRole);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}
