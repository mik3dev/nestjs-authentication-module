import type { ConsumeResult, RefreshTokenRecord, RefreshTokenStore, SessionData } from '@mik3dev/nestjs-auth';
import type { Pool } from 'pg';

type ConsumedRow = {
  family_id: string;
  expires_at: string;
  family_expires_at: string | null;
  session: SessionData;
};

const NOT_REVOKED = 'NOT EXISTS (SELECT 1 FROM revoked_families r WHERE r.family_id = t.family_id)';

/**
 * Refresh tokens in Postgres. Rotation is atomic per hash: the single UPDATE below flips
 * `consumed_at` for exactly one of any number of concurrent callers (row lock + re-check).
 */
export class PgRefreshTokenStore implements RefreshTokenStore {
  constructor(private readonly pool: Pool) {}

  async save(record: RefreshTokenRecord): Promise<void> {
    // Re-saving an existing hash must not reset its consumed state. A revoked family stores the row
    // too: it consumes as invalid (see consume).
    await this.pool.query(
      `INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at, family_expires_at, session)
       VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (token_hash) DO NOTHING`,
      [
        record.tokenHash,
        record.familyId,
        record.session.subject,
        Math.ceil(record.expiresAt),
        record.familyExpiresAt === undefined ? null : Math.ceil(record.familyExpiresAt),
        JSON.stringify(record.session),
      ],
    );
  }

  async consume(tokenHash: string, now: number): Promise<ConsumeResult> {
    // A non-finite clock passes no expiry comparison: grant nothing and burn nothing.
    if (!Number.isFinite(now)) return { status: 'invalid' };
    // `o` is the pre-update row: RETURNING gives the session while the stored one is cleared (slim marker).
    const consumed = await this.pool.query<ConsumedRow>(
      `UPDATE refresh_tokens t SET consumed_at = $2::float8, session = NULL
         FROM refresh_tokens o
        WHERE t.token_hash = $1 AND o.token_hash = t.token_hash
          AND t.consumed_at IS NULL AND t.expires_at > $2::float8 AND ${NOT_REVOKED}
        RETURNING t.family_id, t.expires_at, t.family_expires_at, o.session`,
      [tokenHash, now],
    );
    const row = consumed.rows[0];
    if (row) {
      return {
        status: 'ok',
        record: {
          tokenHash,
          familyId: row.family_id,
          expiresAt: Number(row.expires_at),
          ...(row.family_expires_at === null ? {} : { familyExpiresAt: Number(row.family_expires_at) }),
          session: row.session,
        },
      };
    }
    // Already consumed (and still live, family not revoked) = a replay; anything else is invalid.
    const reused = await this.pool.query<{ family_id: string }>(
      `UPDATE refresh_tokens t SET consumed_at = GREATEST(consumed_at, $2::float8)
        WHERE t.token_hash = $1 AND t.consumed_at IS NOT NULL AND t.expires_at > $2::float8 AND ${NOT_REVOKED}
        RETURNING t.family_id`,
      [tokenHash, now],
    );
    const replay = reused.rows[0];
    return replay ? { status: 'reused', familyId: replay.family_id } : { status: 'invalid' };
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
