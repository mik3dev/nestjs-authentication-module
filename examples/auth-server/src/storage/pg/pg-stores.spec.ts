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

  it('clears the session of a consumed token (slim marker)', async () => {
    const pool = await freshPool();
    const store = new PgRefreshTokenStore(pool);
    await store.save({
      tokenHash: 'h',
      familyId: 'f',
      expiresAt: 2_000,
      session: { subject: 's', amr: [], authTimeSec: 1, claims: {} },
    });
    await store.consume('h', 1_000);
    const { rows } = await pool.query('SELECT session, consumed_at FROM refresh_tokens WHERE token_hash = $1', ['h']);
    expect(rows[0].session).toBeNull();
    expect(Number(rows[0].consumed_at)).toBe(1_000);
    // The subject outlives the session: it names the user in the `refresh.reused` event.
    expect(await store.consume('h', 1_500)).toEqual({ status: 'reused', familyId: 'f', subject: 's' });
  });
});
