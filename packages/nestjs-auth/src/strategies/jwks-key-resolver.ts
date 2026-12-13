/** A public key from a remote JWKS. */
export interface JwksKey {
  kid?: string;
  publicKey: string;
}

export interface JwksKeyResolverOptions {
  /** Minimum time between two JWKS fetches. Default 30 s. */
  cooldownMs?: number;
  /** Key set age after which it is refreshed on the next request. Default 10 min. */
  maxAgeMs?: number;
  /** Called when a refresh fails but cached keys keep being served (at most once per cooldown). */
  onRefreshError?: (error: unknown) => void;
  /** Clock, injectable for tests. */
  now?: () => number;
}

const ALLOWED_ALG = 'RS256';

/**
 * Resolves the verification key for a JWT from a remote JWKS.
 *
 * Unlike jwks-rsa's per-kid cache + rate limiter (where unknown kids burn the
 * fetch budget and lock out valid tokens), the whole key set is cached and the
 * network is hit at most once per cooldown, whatever kids attackers send.
 * Header checks run before any fetch.
 */
export class JwksKeyResolver {
  private keys = new Map<string | undefined, string>();
  private fetchedAt?: number;
  private lastAttemptAt?: number;
  private inFlight?: Promise<void>;
  private readonly cooldownMs: number;
  private readonly maxAgeMs: number;
  private readonly now: () => number;
  private readonly onRefreshError: (error: unknown) => void;

  constructor(
    private readonly fetchKeys: () => Promise<JwksKey[]>,
    options: JwksKeyResolverOptions = {},
  ) {
    this.cooldownMs = options.cooldownMs ?? 30_000;
    this.maxAgeMs = options.maxAgeMs ?? 10 * 60_000;
    this.now = options.now ?? Date.now;
    this.onRefreshError = options.onRefreshError ?? (() => {});
  }

  async resolve(rawJwt: string): Promise<string> {
    const kid = parseKid(rawJwt);
    if (this.fetchedAt !== undefined && this.hasKey(kid)) {
      // Stale-while-revalidate: a known kid never waits on the network.
      if (this.now() - this.fetchedAt >= this.maxAgeMs) void this.refresh().catch(() => {});
      return this.select(kid);
    }
    await this.refresh();
    return this.select(kid);
  }

  private hasKey(kid: string | undefined): boolean {
    return kid === undefined ? this.keys.size === 1 : this.keys.has(kid);
  }

  private refresh(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    const now = this.now();
    if (this.lastAttemptAt !== undefined && now - this.lastAttemptAt < this.cooldownMs) {
      return Promise.resolve();
    }
    this.lastAttemptAt = now;
    this.inFlight = this.fetchKeys()
      .then(keys => {
        this.keys = new Map(keys.map(k => [k.kid, k.publicKey]));
        this.fetchedAt = this.now();
      })
      .catch((error: unknown) => {
        // Keep serving a stale key set if we have one; fail only when there is none.
        if (this.keys.size === 0) throw new Error('JWKS unavailable', { cause: error });
        this.onRefreshError(error);
      })
      .finally(() => {
        this.inFlight = undefined;
      });
    return this.inFlight;
  }

  private select(kid: string | undefined): string {
    if (kid === undefined) {
      if (this.keys.size !== 1) throw new Error('Token has no kid and the JWKS has several keys');
      return [...this.keys.values()][0];
    }
    const key = this.keys.get(kid);
    if (key === undefined) throw new Error('Unknown kid');
    return key;
  }
}

function parseKid(rawJwt: string): string | undefined {
  const [encodedHeader, , signature] = rawJwt.split('.');
  if (!encodedHeader || signature === undefined) throw new Error('Malformed JWT');
  let header: unknown;
  try {
    header = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Malformed JWT header');
  }
  if (typeof header !== 'object' || header === null) throw new Error('Malformed JWT header');
  const { alg, kid } = header as { alg?: unknown; kid?: unknown };
  if (alg !== ALLOWED_ALG) throw new Error('Unsupported alg');
  if (kid !== undefined && typeof kid !== 'string') throw new Error('Invalid kid');
  return kid;
}
