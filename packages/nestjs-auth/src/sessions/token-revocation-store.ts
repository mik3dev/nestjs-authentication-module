/**
 * Denylist of revoked access-token ids (`jti`). All times are epoch milliseconds.
 */
export interface TokenRevocationStore {
  /** Marks `jti` revoked until `expiresAt` (epoch ms); the entry may be forgotten from then on. */
  revoke(jti: string, expiresAt: number): Promise<void>;
  /** True while `jti` is revoked and `now < expiresAt` (epoch ms). */
  isRevoked(jti: string, now: number): Promise<boolean>;
}

/**
 * In-memory revocation store.
 * ponytail: process-local; with several instances a revocation is only seen by the one that took it.
 * Use a shared store (Redis, DB) in clustered deployments.
 */
export class MemoryTokenRevocationStore implements TokenRevocationStore {
  private readonly entries = new Map<string, number>();

  async revoke(jti: string, expiresAt: number): Promise<void> {
    this.entries.set(jti, Math.max(expiresAt, this.entries.get(jti) ?? 0));
  }

  async isRevoked(jti: string, now: number): Promise<boolean> {
    this.prune(now);
    return this.entries.has(jti);
  }

  private prune(now: number): void {
    for (const [jti, expiresAt] of this.entries) {
      if (expiresAt <= now) this.entries.delete(jti);
    }
  }
}
