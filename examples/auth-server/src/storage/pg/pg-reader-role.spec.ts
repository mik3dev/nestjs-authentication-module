import { randomBytes } from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, describe, expect, it } from 'vitest';
import { migrate } from './migrate.js';
import { PgTokenRevocationStore } from './pg-token-revocation.store.js';
import { usePgTestDb } from './pg-test-db.js';

const PERMISSION_DENIED = '42501';

/** A connection string for `role` on the same database and schema as `url`. */
function asRole(url: string, role: { name: string; password: string }): string {
  const copy = new URL(url);
  copy.username = role.name;
  copy.password = role.password;
  return copy.toString();
}

// The least-privilege role migrate() sets up for resource-api: SELECT on revoked_jtis, nothing else.
describe.skipIf(!process.env.DATABASE_URL)('migrate: resource-api reader role', () => {
  const { freshPool, freshUrl } = usePgTestDb();
  const role = { name: `t_reader_${randomBytes(4).toString('hex')}`, password: randomBytes(18).toString('base64url') };
  const pools: Pool[] = [];
  afterAll(async () => {
    await Promise.all(pools.splice(0).map((p) => p.end()));
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    try {
      await admin.query(`DROP OWNED BY "${role.name}"`).catch(() => undefined);
      await admin.query(`DROP ROLE IF EXISTS "${role.name}"`);
    } finally {
      await admin.end();
    }
  });

  it('creates the role once, grants SELECT on revoked_jtis only, and is idempotent', async () => {
    const url = await freshUrl();
    const owner = new Pool({ connectionString: url });
    pools.push(owner);
    await migrate(owner, { readerRole: role });
    await migrate(owner, { readerRole: role }); // existing role: grants again, no error
    await new PgTokenRevocationStore(owner).revoke('jti-1', Date.now() + 60_000);

    const reader = new Pool({ connectionString: asRole(url, role) });
    pools.push(reader);
    expect(await new PgTokenRevocationStore(reader).isRevoked('jti-1', Date.now())).toBe(true);
    for (const sql of [
      "INSERT INTO revoked_jtis (jti, expires_at) VALUES ('x', 1)",
      "INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at) VALUES ('h', 'f', 's', 1)",
      'SELECT 1 FROM users',
      'SELECT 1 FROM refresh_tokens',
      "DELETE FROM revoked_jtis WHERE jti = 'jti-1'",
      'CREATE TABLE evil (x int)',
    ]) {
      await expect(reader.query(sql), sql).rejects.toMatchObject({ code: PERMISSION_DENIED });
    }
  });

  it('grants an existing role without a password (role created out of band)', async () => {
    const pool = await freshPool(); // migrated without a role
    await expect(migrate(pool, { readerRole: { name: role.name } })).resolves.toBeUndefined();
  });

  it('refuses a superuser (or the connecting role) with a constant error', async () => {
    const pool = await freshPool();
    const { rows } = await pool.query<{ u: string }>('SELECT current_user AS u');
    await expect(migrate(pool, { readerRole: { name: rows[0]!.u } })).rejects.toThrow(/^invalid resource-api role$/);
  });

  it('refuses a missing role without a password with a constant error', async () => {
    const pool = await freshPool();
    await expect(migrate(pool, { readerRole: { name: `t_missing_${randomBytes(4).toString('hex')}` } })).rejects.toThrow(
      /^invalid resource-api role$/,
    );
  });
});
