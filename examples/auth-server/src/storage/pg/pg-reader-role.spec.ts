import { randomBytes } from 'node:crypto';
import pg, { Pool } from 'pg';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { migrate } from './migrate.js';
import { PgTokenRevocationStore } from './pg-token-revocation.store.js';
import { usePgTestDb } from './pg-test-db.js';
import { scramSha256Verifier } from './scram.js';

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
  const extraRoles: string[] = [];
  const outOfBand = async (attributes: string): Promise<string> => {
    const name = `t_oob_${randomBytes(4).toString('hex')}`;
    extraRoles.push(name);
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    try {
      await admin.query(`CREATE ROLE "${name}" ${attributes}`);
    } finally {
      await admin.end();
    }
    return name;
  };
  afterAll(async () => {
    await Promise.all(pools.splice(0).map((p) => p.end()));
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    try {
      await admin.query(`DROP OWNED BY "${role.name}"`).catch(() => undefined);
      await admin.query(`DROP ROLE IF EXISTS "${role.name}"`);
      for (const name of extraRoles.reverse()) {
        await admin.query(`DROP OWNED BY "${name}"`).catch(() => undefined);
        await admin.query(`DROP ROLE IF EXISTS "${name}"`);
      }
    } finally {
      await admin.end();
    }
  });

  it('creates the role once, grants SELECT on revoked_jtis only, and is idempotent', async () => {
    const url = await freshUrl();
    const owner = new Pool({ connectionString: url });
    pools.push(owner);
    const sent = vi.spyOn(pg.Client.prototype, 'query');
    try {
      await migrate(owner, { readerRole: role });
      // Only a SCRAM verifier goes over the wire (and into any server log): never the password.
      const texts = sent.mock.calls.map(([q]) => (typeof q === 'string' ? q : JSON.stringify(q)));
      expect(texts.some((t) => t.includes(role.password))).toBe(false);
      expect(texts.some((t) => /PASSWORD 'SCRAM-SHA-256\$4096:/.test(t))).toBe(true);
    } finally {
      sent.mockRestore();
    }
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

  it.each([
    ['CREATEDB', 'LOGIN CREATEDB'],
    ['CREATEROLE', 'LOGIN CREATEROLE'],
    ['BYPASSRLS', 'LOGIN BYPASSRLS'],
    ['REPLICATION', 'LOGIN REPLICATION'],
  ])('refuses an existing role with %s (constant error)', async (_name, attributes) => {
    const name = await outOfBand(attributes);
    const pool = await freshPool();
    await expect(migrate(pool, { readerRole: { name } })).rejects.toThrow(/^invalid resource-api role$/);
  });

  it('refuses an existing role that is a member of any role (constant error)', async () => {
    const group = await outOfBand('NOLOGIN');
    const name = await outOfBand('LOGIN');
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    try {
      await admin.query(`GRANT "${group}" TO "${name}"`);
    } finally {
      await admin.end();
    }
    const pool = await freshPool();
    await expect(migrate(pool, { readerRole: { name } })).rejects.toThrow(/^invalid resource-api role$/);
  });

  it('tolerates the role being created concurrently (another database / issuer): no duplicate error', async () => {
    const racer = { name: `t_race_${randomBytes(4).toString('hex')}`, password: randomBytes(18).toString('base64url') };
    extraRoles.push(racer.name);
    const other = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await other.connect();
    try {
      // The other issuer's CREATE ROLE is in flight (uncommitted) when ours runs.
      await other.query('BEGIN');
      await other.query(`CREATE ROLE "${racer.name}" LOGIN PASSWORD '${scramSha256Verifier(racer.password)}'`);
      const pool = await freshPool();
      const ours = migrate(pool, { readerRole: racer });
      await new Promise((resolve) => setTimeout(resolve, 300));
      await other.query('COMMIT');
      await expect(ours).resolves.toBeUndefined();
    } finally {
      await other.end();
    }
  });

  // Each DROP DATABASE waits for a checkpoint: seconds on a busy disk, so the default 5 s is too short.
  it('two issuers in different databases create the same role at once: both boot', { timeout: 30_000 }, async () => {
    const racer = { name: `t_race_${randomBytes(4).toString('hex')}`, password: randomBytes(18).toString('base64url') };
    extraRoles.push(racer.name);
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    const dbs = [0, 1].map(() => `t_db_${randomBytes(4).toString('hex')}`);
    try {
      for (const db of dbs) await admin.query(`CREATE DATABASE "${db}"`);
      const urls = dbs.map((db) => Object.assign(new URL(process.env.DATABASE_URL as string), { pathname: `/${db}` }).toString());
      const owners = urls.map((connectionString) => new Pool({ connectionString }));
      // DROP DATABASE ... WITH (FORCE) below can terminate a client that is still closing (57P01): ignore it.
      for (const owner of owners) owner.on('error', () => undefined);
      try {
        await Promise.all(owners.map((owner) => migrate(owner, { readerRole: racer })));
      } finally {
        await Promise.all(owners.map((owner) => owner.end()));
      }
    } finally {
      for (const db of dbs) await admin.query(`DROP DATABASE IF EXISTS "${db}" WITH (FORCE)`);
      await admin.end();
    }
  });
});
