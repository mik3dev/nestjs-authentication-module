import type { TokenRevocationStore } from '@mik3dev/nestjs-auth';
import type { Pool } from 'pg';

/** Shared revocation denylist: the issuer and every resource server read the same table. */
export class PgTokenRevocationStore implements TokenRevocationStore {
  constructor(private readonly pool: Pool) {}

  async revoke(jti: string, expiresAt: number): Promise<void> {
    if (!Number.isFinite(expiresAt)) throw new Error('expiresAt must be a finite number');
    await this.pool.query(
      `INSERT INTO revoked_jtis (jti, expires_at) VALUES ($1, $2)
       ON CONFLICT (jti) DO UPDATE SET expires_at = GREATEST(revoked_jtis.expires_at, EXCLUDED.expires_at)`,
      [jti, Math.ceil(expiresAt)],
    );
  }

  async isRevoked(jti: string, now: number): Promise<boolean> {
    // A non-finite clock cannot prove expiry: a revoked jti stays revoked (fail closed).
    const { rowCount } = Number.isFinite(now)
      ? await this.pool.query('SELECT 1 FROM revoked_jtis WHERE jti = $1 AND expires_at > $2::float8', [jti, now])
      : await this.pool.query('SELECT 1 FROM revoked_jtis WHERE jti = $1', [jti]);
    return rowCount === 1;
  }
}
