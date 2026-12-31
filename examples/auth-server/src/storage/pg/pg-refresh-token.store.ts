import type { ConsumeResult, RefreshTokenRecord, RefreshTokenStore, SessionData } from '@mik3dev/nestjs-auth';
import type { Pool } from 'pg';

type LiveRow = {
  family_id: string;
  expires_at: number;
  family_expires_at: number | null;
  session: SessionData;
};
type UsedRow = { family_id: string; subject: string; client_id: string | null };

const ok = (tokenHash: string, row: LiveRow): ConsumeResult => ({
  status: 'ok',
  record: {
    tokenHash,
    familyId: row.family_id,
    expiresAt: row.expires_at,
    ...(row.family_expires_at === null ? {} : { familyExpiresAt: row.family_expires_at }),
    session: row.session,
  },
});
const reused = (row: UsedRow): ConsumeResult => ({
  status: 'reused',
  familyId: row.family_id,
  subject: row.subject,
  clientId: row.client_id ?? undefined,
});

const NOT_REVOKED = 'NOT EXISTS (SELECT 1 FROM revoked_families r WHERE r.family_id = t.family_id)';

/**
 * Refresh tokens in Postgres. Rotation is atomic per hash: the single UPDATE below flips
 * `consumed_at` for exactly one of any number of concurrent callers (row lock + re-check).
 */
export class PgRefreshTokenStore implements RefreshTokenStore {
  constructor(private readonly pool: Pool) {}

  async save(record: RefreshTokenRecord): Promise<void> {
    // Postgres sorts NaN above every number: such a token would never expire.
    if (!Number.isFinite(record.expiresAt)) throw new Error('expiresAt must be a finite number');
    // Re-saving an existing hash must not reset its consumed state. A revoked family stores the row
    // too: it consumes as invalid (see consume).
    await this.pool.query(
      `INSERT INTO refresh_tokens (token_hash, family_id, subject, client_id, expires_at, family_expires_at, session)
       VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (token_hash) DO NOTHING`,
      [
        record.tokenHash,
        record.familyId,
        record.session.subject,
        record.session.clientId ?? null,
        record.expiresAt,
        record.familyExpiresAt === undefined ? null : record.familyExpiresAt,
        JSON.stringify(record.session),
      ],
    );
  }

  async find(tokenHash: string, now: number): Promise<ConsumeResult> {
    if (!Number.isFinite(now)) return { status: 'invalid' };
    const { rows } = await this.pool.query<LiveRow & UsedRow & { consumed_at: number | null }>(
      `SELECT t.family_id, t.subject, t.client_id, t.expires_at, t.family_expires_at, t.session, t.consumed_at
         FROM refresh_tokens t
        WHERE t.token_hash = $1 AND (t.consumed_at IS NOT NULL OR t.expires_at > $2) AND ${NOT_REVOKED}`,
      [tokenHash, now],
    );
    const row = rows[0];
    if (row === undefined) return { status: 'invalid' };
    return row.consumed_at === null ? ok(tokenHash, row) : reused(row);
  }

  async consume(tokenHash: string, now: number): Promise<ConsumeResult> {
    // A non-finite clock passes no expiry comparison: grant nothing and burn nothing.
    if (!Number.isFinite(now)) return { status: 'invalid' };
    // `o` is the pre-update row: RETURNING gives the session while the stored one is cleared (slim marker).
    const consumed = await this.pool.query<LiveRow>(
      `UPDATE refresh_tokens t SET consumed_at = $2, session = NULL
         FROM refresh_tokens o
        WHERE t.token_hash = $1 AND o.token_hash = t.token_hash
          AND t.consumed_at IS NULL AND t.expires_at > $2 AND ${NOT_REVOKED}
        RETURNING t.family_id, t.expires_at, t.family_expires_at, o.session`,
      [tokenHash, now],
    );
    const row = consumed.rows[0];
    if (row) return ok(tokenHash, row);
    // Already consumed (family not revoked) = a replay, also past its own expiry: the thief may hold a
    // later token of the family. Anything else is invalid.
    const used = await this.pool.query<UsedRow>(
      `UPDATE refresh_tokens t SET consumed_at = GREATEST(consumed_at, $2)
        WHERE t.token_hash = $1 AND t.consumed_at IS NOT NULL AND ${NOT_REVOKED}
        RETURNING t.family_id, t.subject, t.client_id`,
      [tokenHash, now],
    );
    const replay = used.rows[0];
    return replay ? reused(replay) : { status: 'invalid' };
  }

  async revokeFamily(familyId: string): Promise<void> {
    await this.pool.query('INSERT INTO revoked_families (family_id) VALUES ($1) ON CONFLICT DO NOTHING', [familyId]);
  }

  async revokeSubject(subject: string): Promise<void> {
    // Only families that exist now: a later login makes a new family id.
    await this.pool.query(
      `INSERT INTO revoked_families (family_id)
       SELECT DISTINCT family_id FROM refresh_tokens WHERE subject = $1 ON CONFLICT DO NOTHING`,
      [subject],
    );
  }
}
