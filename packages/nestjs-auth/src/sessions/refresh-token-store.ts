/** What a refresh token's session carries across rotations. */
export interface SessionData {
  subject: string;
  amr: string[];
  /** Original authentication time, epoch seconds. */
  authTimeSec: number;
  scope?: string;
  roles?: string[];
  claims: Record<string, unknown>;
}

/** One stored refresh token. Only the hash of the token is stored, never the token. Times are epoch ms. */
export interface RefreshTokenRecord {
  tokenHash: string;
  familyId: string;
  /** Epoch ms; the token is invalid at and after this instant. */
  expiresAt: number;
  /**
   * Absolute deadline of the whole family (epoch ms, from `sessionMaxAge`); undefined = no cap.
   * Stores only keep it; the service enforces it.
   */
  familyExpiresAt?: number;
  session: SessionData;
}

export type ConsumeResult =
  | { status: 'ok'; record: RefreshTokenRecord }
  /** The token was already consumed: a replay. The caller should revoke `familyId`. */
  | { status: 'reused'; familyId: string }
  | { status: 'invalid' };

/**
 * Persistence port for rotating refresh tokens. All times are epoch milliseconds.
 */
export interface RefreshTokenStore {
  /** Stores a record. Saving into an already revoked family yields a token that consumes as `invalid`. */
  save(record: RefreshTokenRecord): Promise<void>;
  /**
   * Marks `tokenHash` consumed and returns it. MUST be atomic per `tokenHash`: of any number of
   * concurrent calls for one hash, exactly one gets `ok` and the others get `reused`.
   * Unknown, expired (`now >= expiresAt`) and revoked-family tokens are `invalid`.
   */
  consume(tokenHash: string, now: number): Promise<ConsumeResult>;
  /** Revokes every token of the family, consumed ones included, and any saved into it later. */
  revokeFamily(familyId: string): Promise<void>;
  /**
   * Revokes the families that exist at call time for `subject`. Families created afterwards
   * (a later login) are not affected.
   */
  revokeSubject(subject: string): Promise<void>;
}

interface Entry {
  readonly record: RefreshTokenRecord;
  consumed: boolean;
}

/**
 * In-memory refresh token store.
 * ponytail: atomic only within one process (consume does all its reads and writes before its
 * first await). Multiple instances need a store with an atomic compare-and-set on the hash.
 */
export class MemoryRefreshTokenStore implements RefreshTokenStore {
  private readonly tokens = new Map<string, Entry>();
  /**
   * familyId -> revoked until (epoch ms). Rule: the tombstone must outlive every token the family
   * can still produce. It covers the latest expiry (and familyExpiresAt) of the records known at
   * revoke time, and save() extends it for each successor that arrives later (sliding expiry).
   * A family revoked with no known records is PENDING (Infinity) until its first save narrows it;
   * save() has no clock, so that is the only sound horizon. A pending tombstone for a family that
   * never saves again stays until the process ends.
   */
  private readonly revokedFamilies = new Map<string, number>();

  async save(record: RefreshTokenRecord): Promise<void> {
    const until = this.revokedFamilies.get(record.familyId);
    if (until !== undefined) {
      // Revoked family (logout racing a refresh): never store a usable successor, and keep the
      // tombstone alive past everything the successor could have lived.
      const known = until === Number.POSITIVE_INFINITY ? 0 : until;
      this.revokedFamilies.set(
        record.familyId,
        Math.max(known, record.expiresAt, record.familyExpiresAt ?? 0),
      );
      return;
    }
    // Re-saving an existing hash must not reset its consumed state.
    if (this.tokens.has(record.tokenHash)) return;
    this.tokens.set(record.tokenHash, { record: structuredClone(record), consumed: false });
  }

  async consume(tokenHash: string, now: number): Promise<ConsumeResult> {
    this.prune(now);
    const entry = this.tokens.get(tokenHash);
    if (entry === undefined) return { status: 'invalid' };
    const { record } = entry;
    if (this.revokedFamilies.has(record.familyId)) return { status: 'invalid' };
    if (entry.consumed) return { status: 'reused', familyId: record.familyId };
    entry.consumed = true;
    return { status: 'ok', record: structuredClone(record) };
  }

  async revokeFamily(familyId: string): Promise<void> {
    this.markRevoked(familyId);
  }

  async revokeSubject(subject: string): Promise<void> {
    const familyIds = new Set<string>();
    for (const { record } of this.tokens.values()) {
      if (record.session.subject === subject) familyIds.add(record.familyId);
    }
    for (const familyId of familyIds) this.markRevoked(familyId);
  }

  private markRevoked(familyId: string): void {
    const existing = this.revokedFamilies.get(familyId);
    let until = existing ?? Number.NEGATIVE_INFINITY;
    let hasLive = false;
    for (const { record, consumed } of this.tokens.values()) {
      if (record.familyId !== familyId) continue;
      if (!consumed) hasLive = true;
      until = Math.max(until, record.expiresAt, record.familyExpiresAt ?? 0);
    }
    // No unconsumed record means a successor may be in flight (consumed, not yet saved): its
    // expiry is unknown, so stay pending (see revokedFamilies) until save() narrows it.
    const pending = existing === undefined && !hasLive;
    this.revokedFamilies.set(familyId, pending ? Number.POSITIVE_INFINITY : until);
  }

  private prune(now: number): void {
    for (const [hash, { record }] of this.tokens) {
      if (record.expiresAt <= now) this.tokens.delete(hash);
    }
    for (const [familyId, until] of this.revokedFamilies) {
      if (until <= now) this.revokedFamilies.delete(familyId);
    }
  }
}
