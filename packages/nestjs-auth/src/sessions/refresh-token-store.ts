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
  /** familyId -> revoked until (epoch ms): the latest expiry of any token seen for the family. */
  private readonly revokedFamilies = new Map<string, number>();

  /** Number of stored token records (test aid; not part of the port). */
  get size(): number {
    return this.tokens.size;
  }

  async save(record: RefreshTokenRecord): Promise<void> {
    this.tokens.set(record.tokenHash, { record: structuredClone(record), consumed: false });
    // Keep a racing revocation alive for as long as the newest token of the family can live.
    const until = this.revokedFamilies.get(record.familyId);
    if (until !== undefined) this.revokedFamilies.set(record.familyId, Math.max(until, record.expiresAt));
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
    let until = this.revokedFamilies.get(familyId) ?? 0;
    for (const { record } of this.tokens.values()) {
      if (record.familyId === familyId) until = Math.max(until, record.expiresAt);
    }
    this.revokedFamilies.set(familyId, until);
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
