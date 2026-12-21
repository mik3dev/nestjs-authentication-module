import { readFile } from 'node:fs/promises';
import { escapeIdentifier, escapeLiteral, type Pool, type PoolClient } from 'pg';
import { scramSha256Verifier } from './scram.js';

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

// A role this boot must refuse: any power beyond LOGIN (superuser, CREATEROLE, CREATEDB, BYPASSRLS,
// REPLICATION), membership in any role (pg_write_all_data, the issuer's owner role...), or the
// issuer's own role. Checked after creation too, so a role made out of band gets the same scrutiny.
const ROLE_STATE = `SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication
    OR r.rolname = current_user
    OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid) AS unsafe
  FROM pg_roles r WHERE r.rolname = $1`;
// CREATE ROLE losing a race with another issuer (roles are cluster-wide, the advisory lock is per database).
const DUPLICATE = new Set(['42710', '23505']);

async function roleState(client: PoolClient, name: string): Promise<{ unsafe: boolean } | undefined> {
  return (await client.query<{ unsafe: boolean }>(ROLE_STATE, [name])).rows[0];
}

/** Creates the role; if another issuer created it meanwhile, carries on to the checks. */
async function createRole(client: PoolClient, name: string, password: string): Promise<void> {
  await client.query('SAVEPOINT reader_role');
  try {
    // DDL takes no bind parameters: only a client-computed SCRAM verifier is sent (and could be
    // logged by the server), never the password.
    await client.query(
      `CREATE ROLE ${escapeIdentifier(name)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD ${escapeLiteral(scramSha256Verifier(password))}`,
    );
  } catch (error) {
    if (!DUPLICATE.has((error as { code?: string }).code ?? '')) throw error;
    await client.query('ROLLBACK TO SAVEPOINT reader_role');
  }
  await client.query('RELEASE SAVEPOINT reader_role');
}

/**
 * resource-api only reads the denylist: `USAGE` on this schema and `SELECT` on `revoked_jtis`,
 * every other privilege on the issuer's tables revoked. A role with any extra power (see
 * ROLE_STATE) is refused. An existing role keeps its password (rotate it out of band).
 */
async function grantReaderRole(client: PoolClient, role: ReaderRole): Promise<void> {
  if ((await roleState(client, role.name)) === undefined) {
    if (role.password === undefined) throw new Error(INVALID_ROLE);
    await createRole(client, role.name, role.password);
  }
  const state = await roleState(client, role.name);
  if (state === undefined || state.unsafe) throw new Error(INVALID_ROLE);
  const name = escapeIdentifier(role.name);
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
