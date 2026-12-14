/**
 * Denylist of revoked access-token ids (`jti`). All times are epoch milliseconds.
 */
export interface TokenRevocationStore {
  /**
   * Marks `jti` revoked until `expiresAt` (epoch ms, finite); the entry may be forgotten from
   * then on.
   */
  revoke(jti: string, expiresAt: number): Promise<void>;
  /** True while `jti` is revoked and `now < expiresAt` (epoch ms). */
  isRevoked(jti: string, now: number): Promise<boolean>;
}

/** Expired entries are swept at most once per this interval, on isRevoked (revoke has no clock). */
const PRUNE_INTERVAL_MS = 60_000;

/**
 * In-memory revocation store.
 * ponytail: process-local; with several instances a revocation is only seen by the one that took it.
 * Use a shared store (Redis, DB) in clustered deployments.
 */
export class MemoryTokenRevocationStore implements TokenRevocationStore {
  private readonly entries = new Map<string, number>();
  private lastPruneAt = Number.NEGATIVE_INFINITY;
  /** Number of prune passes run; read by tests only. */
  private pruneRuns = 0;

  async revoke(jti: string, expiresAt: number): Promise<void> {
    // NaN would never compare as unexpired, so the jti would silently stay usable.
    if (!Number.isFinite(expiresAt)) throw new Error('expiresAt must be a finite number');
    this.entries.set(jti, Math.max(expiresAt, this.entries.get(jti) ?? 0));
  }

  async isRevoked(jti: string, now: number): Promise<boolean> {
    this.prune(now);
    // Expiry is checked per entry: a prune may not have run since the entry expired.
    const expiresAt = this.entries.get(jti);
    if (expiresAt === undefined) return false;
    // A non-finite clock cannot prove expiry: a revoked jti stays revoked (fail closed).
    return !Number.isFinite(now) || now < expiresAt;
  }

  private prune(now: number): void {
    // A non-finite now would drop everything (Infinity) or freeze the schedule via lastPruneAt.
    // A backward clock step (now < lastPruneAt) prunes and resets the schedule; otherwise pruning
    // would stall until the clock caught up. Pruning at an earlier now only drops less.
    // ponytail: a flapping clock rescans on each step back; add a tolerance if that shows up.
    if (!Number.isFinite(now)) return;
    if (now >= this.lastPruneAt && now < this.lastPruneAt + PRUNE_INTERVAL_MS) return;
    this.lastPruneAt = now;
    this.pruneRuns += 1;
    // ponytail: amortized full scan, O(entries) at most once per PRUNE_INTERVAL_MS; switch to an
    // expiry heap if it shows up in profiles.
    for (const [jti, expiresAt] of this.entries) {
      if (expiresAt <= now) this.entries.delete(jti);
    }
  }
}
