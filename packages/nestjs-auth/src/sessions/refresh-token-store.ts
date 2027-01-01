/**
 * What a refresh token's session carries across rotations.
 *
 * Store it whole, as one JSON value: a later minor version may add fields. `clientId`, `audience` and
 * `loginId` are required keys so that a store that rebuilds the session field by field does not
 * compile without them: a lost `audience` would turn a token for another API into one for the
 * issuer's own. When read, `null` or a missing key means not given.
 */
export interface SessionData {
  /** The `sub` of the session. */
  subject: string;
  /** The client the session was issued to: claim `client_id`. */
  clientId: string | undefined;
  /** The `aud` of its access tokens, only when `issueSession` was given one. */
  audience: string | undefined;
  /** The login it belongs to: claim `sid`. */
  loginId: string | undefined;
  /** Authentication methods (RFC 8176). */
  amr: string[];
  /** Original authentication time, epoch seconds. */
  authTimeSec: number;
  /** Space-delimited OAuth scope. */
  scope?: string;
  /** Roles frozen at login. */
  roles?: string[];
  /** Extra access-token claims, already validated and with reserved names dropped. */
  claims: Record<string, unknown>;
}

/** One stored refresh token. Only the hash of the token is stored, never the token. Times are epoch ms. */
export interface RefreshTokenRecord {
  /** SHA-256 hex of the opaque token. */
  tokenHash: string;
  /** Rotation family: every successor of a login shares it. The same value is `sessionId` in `AuthEvent`. */
  familyId: string;
  /** Epoch ms; the token cannot be used at and after this instant. */
  expiresAt: number;
  /**
   * Absolute deadline of the whole family (epoch ms, from `sessionMaxAge`); undefined = no cap.
   * Stores only keep it; the service enforces it.
   */
  familyExpiresAt?: number;
  /** What the session carries across rotations. */
  session: SessionData;
}

/** Answer of `RefreshTokenStore.find` and `RefreshTokenStore.consume`. */
export type ConsumeResult =
  | {
      /** The token is valid; after `consume`, it is now used. */
      status: 'ok';
      /** The token's record. */
      record: RefreshTokenRecord;
    }
  /**
   * The token was already consumed: a replay, also after its own expiry. The caller should revoke
   * `familyId`.
   */
  | {
      /** The token was consumed before. */
      status: 'reused';
      /** Family to revoke. */
      familyId: string;
      /** The session's subject, only used to report the reuse in `onAuthEvent`. */
      subject?: string;
      /**
       * `SessionData.clientId` of the used token, so keep it when the token is used. With it, a used
       * token presented by another client does not end the session of its owner. Not given
       * (`undefined`, `null`, empty) always counts as a replay.
       */
      clientId: string | undefined;
    }
  | {
      /** Unknown or revoked-family token, or one that expired without being used. */
      status: 'invalid';
    };

/**
 * Persistence port for rotating refresh tokens. All times are epoch milliseconds.
 */
export interface RefreshTokenStore {
  /**
   * Stores a record. Saving into an already revoked family yields a token that consumes as `invalid`.
   *
   * Neither this nor `consume` may touch the other tokens of the family: `refreshSession` saves the
   * new token before it uses up the old one, so for a moment both are valid. A refresh that fails in
   * between leaves a record whose token nobody has; it expires like any other.
   */
  save(record: RefreshTokenRecord): Promise<void>;
  /**
   * What `consume` would answer now, without changing anything, not even the time of last use. It is
   * how `refreshSession` checks the client and `familyExpiresAt`, and prepares the next session, before it
   * uses the token up. It must see
   * what `consume` sees (the primary, used tokens included): a token that it misses is compared only
   * after `consume`, when another client has already used it up.
   *
   * Only for a used token whose whole family has expired may the two differ (`reused` or `invalid`).
   */
  find(tokenHash: string, now: number): Promise<ConsumeResult>;
  /**
   * Marks `tokenHash`, and no other token, consumed and returns it. MUST be atomic per `tokenHash`: of any number of
   * concurrent calls for one hash, exactly one gets `ok` and the others get `reused`.
   * Unknown and revoked-family tokens are `invalid`, and so is a token that expired
   * (`now >= expiresAt`) without being used.
   *
   * A used token is `reused` whatever its own expiry, as long as any token of its family has not
   * expired: whoever used it may hold that one. So keep used tokens until the whole family has
   * expired. After that, either `reused` or `invalid` will do.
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

/**
 * What is kept of a consumed token: enough to detect reuse and to revoke its family (by id or by
 * subject), but no session data. The map key is the hash, so there is no tokenHash copy.
 */
interface ConsumedMarker {
  readonly familyId: string;
  readonly subject: string;
  readonly clientId: string | undefined;
  readonly expiresAt: number;
  readonly familyExpiresAt?: number;
  /** `now` of the latest consume of this token (ok or reused). */
  readonly consumedAt: number;
}

/** A live (unconsumed) token keeps its full record; a consumed one becomes a marker. */
type Entry = RefreshTokenRecord | ConsumedMarker;

function isMarker(entry: Entry): entry is ConsumedMarker {
  return !('session' in entry);
}

function toMarker(record: RefreshTokenRecord, consumedAt: number): ConsumedMarker {
  const { familyId, expiresAt, familyExpiresAt } = record;
  const { subject, clientId } = record.session;
  const base = { familyId, subject, clientId, expiresAt, consumedAt };
  return familyExpiresAt === undefined ? base : { ...base, familyExpiresAt };
}

/**
 * How long after a consume a successor may still be in flight (consumed, not yet saved).
 * `refreshSession` does it in that order only when `find` missed the token or answered differently.
 */
const IN_FLIGHT_GRACE_MS = 5 * 60_000;

/** Expired entries are swept at most once per this interval, on consume (save has no clock). */
const PRUNE_INTERVAL_MS = 60_000;

/**
 * How long an entry keeps its family. A marker does so for the in-flight grace after its latest
 * consume too, so revokeSubject still finds the family of a successor in flight.
 */
function keptUntil(entry: Entry): number {
  return isMarker(entry)
    ? Math.max(entry.expiresAt, entry.consumedAt + IN_FLIGHT_GRACE_MS)
    : entry.expiresAt;
}

/**
 * In-memory refresh token store.
 * ponytail: atomic only within one process (consume does all its reads and writes before its
 * first await). Multiple instances need a store with an atomic compare-and-set on the hash.
 */
export class MemoryRefreshTokenStore implements RefreshTokenStore {
  private readonly tokens = new Map<string, Entry>();
  /** familyId -> hashes of its entries in `tokens`, so that revoking a family is not a full scan. */
  private readonly families = new Map<string, Set<string>>();
  /**
   * familyId -> revoked until (epoch ms). Rule: the tombstone must outlive every token the family
   * can still produce. It covers the latest expiry (and familyExpiresAt) of the records known at
   * revoke time, and save() extends it for each successor that arrives later (sliding expiry).
   * A family revoked with no unconsumed record may have a successor in flight: its tombstone also
   * covers the latest consume of the family plus IN_FLIGHT_GRACE_MS (save() has no clock, so the
   * consume time is the only one known). Records that were never consumed have no successor, so their
   * expiry is enough even when it has passed. Only a family revoked with no entry at all (direct
   * store use) is PENDING (Infinity) until its first save narrows it; such a tombstone for a family
   * that never saves stays until the process ends.
   * Limit: a successor saved more than IN_FLIGHT_GRACE_MS after its predecessor's consume, into a
   * revoked family whose tombstone has been pruned, is stored live.
   */
  private readonly revokedFamilies = new Map<string, number>();
  private lastPruneAt = Number.NEGATIVE_INFINITY;
  /**
   * Latest finite `now` seen by consume. revokeFamily/revokeSubject take no clock, so this is the
   * store's best lower bound on the current time (a backward clock step only makes it later, which
   * errs toward a longer tombstone). Best effort: before any consume, or after a quiet spell, it lags
   * real time and an expired, unpruned record still counts as live (it cannot be consumed anyway).
   */
  private latestNow = Number.NEGATIVE_INFINITY;
  /** Number of prune passes run; read by tests only. */
  private pruneRuns = 0;

  async save(record: RefreshTokenRecord): Promise<void> {
    // NaN would never compare as expired, so the token would live for ever.
    if (!Number.isFinite(record.expiresAt)) throw new Error('expiresAt must be a finite number');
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
    this.tokens.set(record.tokenHash, structuredClone(record));
    const hashes = this.families.get(record.familyId);
    if (hashes === undefined) this.families.set(record.familyId, new Set([record.tokenHash]));
    else hashes.add(record.tokenHash);
  }

  async find(tokenHash: string, now: number): Promise<ConsumeResult> {
    return this.look(tokenHash, now);
  }

  async consume(tokenHash: string, now: number): Promise<ConsumeResult> {
    if (Number.isFinite(now)) this.latestNow = Math.max(this.latestNow, now);
    this.prune(now);
    const result = this.look(tokenHash, now);
    const entry = this.tokens.get(tokenHash);
    if (entry !== undefined && result.status !== 'invalid') {
      this.tokens.set(
        tokenHash,
        isMarker(entry)
          ? { ...entry, consumedAt: Math.max(entry.consumedAt, now) }
          : toMarker(entry, now),
      );
    }
    return result;
  }

  /** The answer for a token as it is now. Synchronous, so `consume` stays atomic. */
  private look(tokenHash: string, now: number): ConsumeResult {
    // A non-finite clock passes no expiry comparison: grant nothing and burn nothing.
    if (!Number.isFinite(now)) return { status: 'invalid' };
    const entry = this.tokens.get(tokenHash);
    if (entry === undefined || this.revokedFamilies.has(entry.familyId)) {
      return { status: 'invalid' };
    }
    if (!isMarker(entry)) {
      // Checked here too: a prune may not have run since the token expired.
      if (now >= entry.expiresAt) return { status: 'invalid' };
      return { status: 'ok', record: structuredClone(entry) };
    }
    // A used token is a replay however old it is: the thief may hold a later one of the family.
    const { familyId, subject, clientId } = entry;
    return { status: 'reused', familyId, subject, clientId };
  }

  async revokeFamily(familyId: string): Promise<void> {
    this.markRevoked(familyId);
  }

  async revokeSubject(subject: string): Promise<void> {
    const familyIds = new Set<string>();
    for (const entry of this.tokens.values()) {
      const entrySubject = isMarker(entry) ? entry.subject : entry.session.subject;
      if (entrySubject === subject) familyIds.add(entry.familyId);
    }
    for (const familyId of familyIds) this.markRevoked(familyId);
  }

  private markRevoked(familyId: string): void {
    const existing = this.revokedFamilies.get(familyId);
    let until = existing ?? Number.NEGATIVE_INFINITY;
    let hasLive = false;
    let lastConsumeAt: number | undefined;
    const hashes = this.families.get(familyId);
    for (const hash of hashes ?? []) {
      const entry = this.tokens.get(hash);
      if (entry === undefined) continue;
      if (isMarker(entry)) {
        lastConsumeAt = Math.max(lastConsumeAt ?? entry.consumedAt, entry.consumedAt);
      } else if (entry.expiresAt > this.latestNow) {
        // An expired record not yet pruned cannot be consumed, so it is not a live successor.
        hasLive = true;
      }
      until = Math.max(until, entry.expiresAt, entry.familyExpiresAt ?? 0);
    }
    // No live record means a successor may be in flight (consumed, not yet saved): its expiry is
    // unknown, so cover the in-flight grace after the latest consume (see revokedFamilies). With no
    // entry at all, stay pending until save() narrows it; entries that only expired need no more.
    if (existing === undefined && !hasLive) {
      if (hashes === undefined) until = Number.POSITIVE_INFINITY;
      else if (lastConsumeAt !== undefined) until = Math.max(until, lastConsumeAt + IN_FLIGHT_GRACE_MS);
    }
    this.revokedFamilies.set(familyId, until);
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
    // ponytail: amortized full scan, O(tokens + tombstones) at most once per PRUNE_INTERVAL_MS;
    // switch to an expiry heap if it shows up in profiles.
    // A family goes as a whole: its used tokens are how a replay is noticed while any other lives.
    const keptFamilies = new Set<string>();
    for (const entry of this.tokens.values()) {
      if (keptUntil(entry) > now) keptFamilies.add(entry.familyId);
    }
    for (const [hash, entry] of this.tokens) {
      if (keptFamilies.has(entry.familyId)) continue;
      this.tokens.delete(hash);
      this.families.delete(entry.familyId);
    }
    // A tombstone outlives the used tokens of its family, or they would be `reused` again.
    for (const [familyId, until] of this.revokedFamilies) {
      if (until <= now && !keptFamilies.has(familyId)) this.revokedFamilies.delete(familyId);
    }
  }
}
