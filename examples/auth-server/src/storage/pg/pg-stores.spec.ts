import { readFile } from 'node:fs/promises';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { refreshTokenStoreContract, tokenRevocationStoreContract, usersRepositoryContract } from '../store.contract.js';
import { migrate } from './migrate.js';
import { PgRefreshTokenStore } from './pg-refresh-token.store.js';
import { PgTokenRevocationStore } from './pg-token-revocation.store.js';
import { usePgTestDb } from './pg-test-db.js';
import { PgUsersRepository } from './pg-users.repository.js';

describe.skipIf(!process.env.DATABASE_URL)('Postgres stores', () => {
  const { freshPool } = usePgTestDb();

  refreshTokenStoreContract(async () => new PgRefreshTokenStore(await freshPool()));
  tokenRevocationStoreContract(async () => new PgTokenRevocationStore(await freshPool()));
  usersRepositoryContract(async () => new PgUsersRepository(await freshPool()));

  // ~25 contract tests each get a pool: they must not all stay open until the file ends.
  let previous: Pool | undefined;
  it('ends each fresh pool when its test finishes (1/2)', async () => {
    previous = await freshPool();
    expect(previous.ended).toBe(false);
  });
  it('ends each fresh pool when its test finishes (2/2)', () => {
    expect(previous?.ended).toBe(true);
  });

  it('indexes refresh_tokens by family (revokeFamily, tombstone cleanup)', async () => {
    const pool = await freshPool();
    const { rows } = await pool.query(
      "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'refresh_tokens'",
    );
    expect(rows.map((r) => r.indexdef as string)).toContainEqual(expect.stringMatching(/\(family_id\)$/));
  });

  it('migrate is idempotent and safe to run concurrently', async () => {
    const pool = await freshPool();
    await Promise.all([migrate(pool), migrate(pool), migrate(pool)]);
  });

  it('the pruning statement of schema.sql drops a family only as a whole', async () => {
    const pool = await freshPool();
    const now = 10_000_000;
    // [token, family, expires_at, consumed_at]
    const rows: Array<[string, string, number, number | null]> = [
      ['used-long-ago', 'live', 1_000, 500],
      ['live', 'live', now + 1, null],
      ['chain-of-in-flight', 'in-flight', 1_000, 500],
      ['in-flight', 'in-flight', now - 1, now - 2], // its successor may not be saved yet
      ['chain-of-racing', 'racing', 1_000, 500],
      ['racing', 'racing', now - 1, null], // its use may not be committed yet
      ['dead-used', 'dead', 1_000, 500],
      ['dead', 'dead', now - 300_000, null],
    ];
    for (const row of rows) {
      await pool.query(
        `INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at, consumed_at)
         VALUES ($1, $2, 's', $3, $4)`,
        row,
      );
    }
    const schema = await readFile(new URL('./schema.sql', import.meta.url), 'utf8');
    const statement = /DELETE FROM refresh_tokens[^;]*;/.exec(schema.replace(/^-- */gm, ''))?.[0];
    await pool.query((statement as string).replaceAll('now_ms', String(now)));
    const left = await pool.query('SELECT token_hash FROM refresh_tokens ORDER BY token_hash');
    expect(left.rows.map((r) => r.token_hash)).toEqual([
      'chain-of-in-flight',
      'chain-of-racing',
      'in-flight',
      'live',
      'racing',
      'used-long-ago',
    ]);
  });

  it('clears the session of a consumed token (slim marker)', async () => {
    const pool = await freshPool();
    const store = new PgRefreshTokenStore(pool);
    await store.save({
      tokenHash: 'h',
      familyId: 'f',
      expiresAt: 2_000,
      session: {
        subject: 's',
        clientId: 'app-1',
        audience: undefined,
        loginId: undefined,
        amr: [],
        authTimeSec: 1,
        claims: {},
      },
    });
    await store.consume('h', 1_000);
    const { rows } = await pool.query('SELECT session, consumed_at FROM refresh_tokens WHERE token_hash = $1', ['h']);
    expect(rows[0].session).toBeNull();
    expect(Number(rows[0].consumed_at)).toBe(1_000);
    // The subject and the client outlive the session: the event names the user, refresh checks the client.
    const reused = { status: 'reused', familyId: 'f', subject: 's', clientId: 'app-1' };
    expect(await store.consume('h', 1_500)).toEqual(reused);
    // A look does not count as a use.
    expect(await store.find('h', 1_800)).toEqual(reused);
    const after = await pool.query('SELECT consumed_at FROM refresh_tokens WHERE token_hash = $1', ['h']);
    expect(after.rows[0].consumed_at).toBe(1_500);
  });

  it('migrate adds client_id to a table made by an older version, and keeps its tokens', async () => {
    const pool = await freshPool();
    await pool.query('ALTER TABLE refresh_tokens DROP COLUMN client_id');
    const session = JSON.stringify({ subject: 's', amr: ['pwd'], authTimeSec: 1, claims: {} });
    await pool.query(
      `INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at, session, consumed_at)
       VALUES ('live', 'f1', 's', 2000, $1, NULL), ('used', 'f2', 's', 2000, NULL, 500)`,
      [session],
    );
    await migrate(pool);
    const store = new PgRefreshTokenStore(pool);
    expect(await store.consume('live', 1_000)).toMatchObject({ status: 'ok', record: { familyId: 'f1' } });
    expect(await store.consume('used', 1_000)).toEqual({
      status: 'reused',
      familyId: 'f2',
      subject: 's',
      clientId: undefined,
    });
  });
});
