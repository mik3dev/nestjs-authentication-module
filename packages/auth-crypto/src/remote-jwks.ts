import type { KeyObject } from 'node:crypto';
import { isSigningAlgorithm, SIGNING_ALGORITHMS, type SigningAlgorithm } from './algorithms';
import { KeyError, KeysUnavailableError, TokenError } from './errors';
import { assertKnownOptions } from './known-options';
import { PRIVATE_MEMBERS } from './jwk-members';
import { importKey } from './keys';
import { ML_DSA_GATE_MESSAGE } from './ml-dsa';
import type { JwsHeaderLike, KeyResolver } from './jwt';

/** Options for `RemoteJwks`. Unknown options are rejected. */
export interface RemoteJwksOptions {
  /** Algorithms a fetched key and a token header may use. Default: the whole allow-list. */
  algorithms?: readonly SigningAlgorithm[];
  /** Minimum time between two JWKS fetches. Default 30 s. */
  cooldownMs?: number;
  /** Key set age after which it is refreshed on the next request. Default 10 min. */
  maxAgeMs?: number;
  /**
   * Longest a cached key set is served without a successful refresh. Past it the set is dropped
   * and resolution fails closed until a refresh succeeds, so blocking the endpoint cannot keep a
   * removed or compromised key valid forever. Default 1 h.
   */
  maxStaleMs?: number;
  /** Abort a fetch slower than this. Default 5 s. */
  timeoutMs?: number;
  /** Reject a response body larger than this. Default 64 KiB. */
  maxBytes?: number;
  /**
   * Called when a fetch fails, whether or not cached keys keep being served, so an unreachable
   * or wrong URL is visible at cold start too (at most once per cooldown). The error never
   * carries response content or the URL. Also called once per refresh, with the fixed message
   * `ML-DSA-65 key skipped: requires Node >= 24.7.0`, when the set holds an allowed ML-DSA-65 key
   * this Node cannot use; the other keys are still served.
   */
  onRefreshError?: (error: unknown) => void;
  /**
   * Allow an `http:` URL (local development and tests). Default false: the URL must be `https:`,
   * because a JWKS fetched over plain http can be swapped by anyone on the path.
   */
  allowInsecureUrl?: boolean;
  /** Clock, injectable for tests. */
  now?: () => number;
  /** fetch, injectable for tests. */
  fetch?: typeof globalThis.fetch;
}

/** The type makes a missing or extra name a compile error. */
const REMOTE_JWKS_OPTIONS: Record<keyof RemoteJwksOptions, true> = {
  algorithms: true,
  cooldownMs: true,
  maxAgeMs: true,
  maxStaleMs: true,
  timeoutMs: true,
  maxBytes: true,
  onRefreshError: true,
  allowInsecureUrl: true,
  now: true,
  fetch: true,
};

interface CachedKey {
  readonly alg: SigningAlgorithm;
  readonly publicKey: KeyObject;
}

/** Thrown when a body passes the size limit, so the read loop can tell it from a read error. */
class SizeLimitError extends Error {}

/** No usable key set and none cached: a token cannot be checked, which says nothing about the token. */
const jwksUnavailable = () => new KeysUnavailableError({ cause: { name: 'JwksUnavailable' } });

/** A fetch failure whose message and cause are fixed strings: no body, no URL. */
function fetchFailure(message: string, cause?: unknown): Error {
  const name = (cause as { name?: unknown } | undefined)?.name;
  return new Error(message, { cause: { name: typeof name === 'string' ? name : 'Error' } });
}

/** importJwk's result for an allowed ML-DSA-65 key that this Node cannot use. */
const ML_DSA_UNSUPPORTED = Symbol('ML_DSA_UNSUPPORTED');

/** Fixed message: no kid, no key data. */
const mlDsaSkippedError = () => new Error('ML-DSA-65 key skipped: requires Node >= 24.7.0');

/** Longest delay of a Node timer; a longer one fires after 1 ms. */
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

/** NaN and non-positive values would silently disable the limit they configure. */
function positive(name: string, value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new KeyError(`${name} must be a finite number greater than 0`);
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Resolves verification keys for a JWT from a remote JWKS.
 *
 * Unlike a per-kid cache + rate limiter (where unknown kids burn the fetch budget and
 * lock out valid tokens), the whole key set is cached and the network is hit at most once per
 * cooldown, whatever kids attackers send. Header checks run before any fetch. The endpoint is
 * treated as hostile: fetches time out, the body is size-capped, redirects are refused, and
 * keys that are unusable (no kid, wrong alg, private members, duplicates) are skipped.
 */
export class RemoteJwks {
  /** KeyResolver backed by the cached JWKS; pass it to `verifyJwt`. */
  readonly resolver: KeyResolver;

  private keys = new Map<string, CachedKey>();
  private fetchedAt?: number;
  private lastAttemptAt?: number;
  private inFlight?: Promise<void>;

  private readonly algorithms: readonly SigningAlgorithm[];
  private readonly cooldownMs: number;
  private readonly maxAgeMs: number;
  private readonly maxStaleMs: number;
  private readonly timeoutMs: number;
  private readonly maxBytes: number;
  private readonly onRefreshError: (error: unknown) => void;
  private readonly now: () => number;
  private readonly doFetch: typeof globalThis.fetch;

  constructor(
    private readonly url: string,
    options: RemoteJwksOptions = {},
  ) {
    assertKnownOptions(options, REMOTE_JWKS_OPTIONS);
    if (!URL.canParse(url)) throw new KeyError('url must be a valid URL');
    const { protocol } = new URL(url);
    if (protocol !== 'https:' && !(protocol === 'http:' && options.allowInsecureUrl === true)) {
      throw new KeyError('url must use https: (http: only with allowInsecureUrl)');
    }
    const listed: unknown =
      options.algorithms === undefined ? SIGNING_ALGORITHMS : options.algorithms;
    // A copy: the caller's list may change later. Spreading also fills holes, which `every` skips.
    const algorithms: unknown[] = Array.isArray(listed) ? [...listed] : [];
    if (algorithms.length === 0 || !algorithms.every(isSigningAlgorithm)) {
      throw new KeyError('algorithms must be a non-empty list of allowed signing algorithms');
    }
    this.algorithms = algorithms;
    this.cooldownMs = positive('cooldownMs', options.cooldownMs, 30_000);
    this.maxAgeMs = positive('maxAgeMs', options.maxAgeMs, 10 * 60_000);
    this.maxStaleMs = positive('maxStaleMs', options.maxStaleMs, 3_600_000);
    this.timeoutMs = positive('timeoutMs', options.timeoutMs, 5_000);
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs > MAX_TIMEOUT_MS) {
      throw new KeyError(`timeoutMs must be an integer of at most ${MAX_TIMEOUT_MS}`);
    }
    this.maxBytes = positive('maxBytes', options.maxBytes, 65_536);
    if (this.maxStaleMs < this.maxAgeMs) throw new KeyError('maxStaleMs must be >= maxAgeMs');
    this.onRefreshError = options.onRefreshError ?? (() => {});
    this.now = options.now ?? Date.now;
    this.doFetch = options.fetch ?? globalThis.fetch;
    this.resolver = header => this.resolve(header);
  }

  private async resolve(header: JwsHeaderLike): Promise<KeyObject> {
    const { alg, kid } = header;
    if (!isSigningAlgorithm(alg) || !this.algorithms.includes(alg)) {
      throw new TokenError({ cause: { name: 'AlgorithmNotAllowed' } });
    }
    // A remote JWKS can hold several keys, so a token without kid is never guessable.
    if (typeof kid !== 'string' || kid === '') {
      throw new TokenError({ cause: { name: 'MissingKid' } });
    }
    this.expireStaleKeys();
    if (this.fetchedAt !== undefined && this.keys.has(kid)) {
      // Stale-while-revalidate: a known kid never waits on the network.
      if (this.now() - this.fetchedAt >= this.maxAgeMs) void this.refresh().catch(() => {});
    } else {
      await this.refresh();
      this.expireStaleKeys(); // the set may have passed maxStaleMs while the refresh failed
      // Nothing cached (cold start, or expired and not yet refreshed): fail closed.
      if (this.keys.size === 0) throw jwksUnavailable();
    }
    const key = this.keys.get(kid);
    if (key === undefined) throw new TokenError({ cause: { name: 'UnknownKid' } });
    // A key is only ever used with the alg it was published for.
    if (key.alg !== alg) throw new TokenError({ cause: { name: 'AlgorithmMismatch' } });
    return key.publicKey;
  }

  private expireStaleKeys(): void {
    if (this.fetchedAt === undefined) return;
    const now = this.now();
    // The clock stepped back: count the age from now, or the set would stay fresh for the whole step.
    // The cooldown moves with it, so a set that looks too old once the clock returns is fetched at once.
    this.fetchedAt = Math.min(this.fetchedAt, now);
    this.lastAttemptAt = Math.min(this.lastAttemptAt ?? now, now);
    if (now - this.fetchedAt >= this.maxStaleMs) {
      this.keys = new Map();
      this.fetchedAt = undefined;
    }
  }

  private refresh(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    const now = this.now();
    if (this.lastAttemptAt !== undefined) {
      // The clock stepped back: wait one cooldown from now, not for the whole step.
      this.lastAttemptAt = Math.min(this.lastAttemptAt, now);
      if (now - this.lastAttemptAt < this.cooldownMs) return Promise.resolve();
    }
    this.lastAttemptAt = now;
    this.inFlight = this.fetchKeys()
      .then(keys => {
        this.keys = keys;
        this.fetchedAt = this.now();
      })
      .catch((error: unknown) => {
        // Keep serving a stale key set if we have one; fail only when there is none.
        // The operator hears about it either way (once per attempt, hence once per cooldown).
        this.reportError(error);
        if (this.keys.size === 0) throw jwksUnavailable();
      })
      .finally(() => {
        this.inFlight = undefined;
      });
    return this.inFlight;
  }

  private async fetchKeys(): Promise<Map<string, CachedKey>> {
    const body = await this.fetchBody();
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      throw fetchFailure('JWKS response is not JSON');
    }
    if (!isRecord(parsed) || !Array.isArray(parsed.keys)) {
      throw fetchFailure('JWKS response has no keys array');
    }

    const usable = new Map<string, CachedKey>();
    const duplicates = new Set<string>();
    let mlDsaSkipped = false;
    for (const jwk of parsed.keys as unknown[]) {
      const entry = await this.importJwk(jwk);
      if (entry === ML_DSA_UNSUPPORTED) mlDsaSkipped = true;
      if (entry === undefined || entry === ML_DSA_UNSUPPORTED) continue;
      if (usable.has(entry.kid) || duplicates.has(entry.kid)) {
        // Which of two keys under one kid is right is unknowable: refuse the kid.
        duplicates.add(entry.kid);
        usable.delete(entry.kid);
      } else {
        usable.set(entry.kid, entry.key);
      }
    }
    // Without this signal, tokens under the skipped ML-DSA key would only fail as an unknown kid.
    if (mlDsaSkipped) this.reportError(mlDsaSkippedError());
    if (usable.size === 0) throw fetchFailure('JWKS has no usable keys');
    return usable;
  }

  private reportError(error: unknown): void {
    try {
      this.onRefreshError(error);
    } catch {
      // A faulty callback must not change key resolution.
    }
  }

  /**
   * Returns undefined for any key that must be skipped (ML_DSA_UNSUPPORTED for an allowed ML-DSA
   * key this Node cannot use); never throws on a bad key.
   */
  private async importJwk(
    jwk: unknown,
  ): Promise<{ kid: string; key: CachedKey } | typeof ML_DSA_UNSUPPORTED | undefined> {
    if (!isRecord(jwk)) return undefined;
    const { kid, alg } = jwk;
    if (typeof kid !== 'string' || kid === '') return undefined;
    if (!isSigningAlgorithm(alg) || !this.algorithms.includes(alg)) return undefined;
    if (PRIVATE_MEMBERS.some(member => member in jwk)) return undefined;
    if (jwk.use !== undefined && jwk.use !== 'sig') return undefined;
    if (
      jwk.key_ops !== undefined &&
      (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify'))
    ) {
      return undefined;
    }
    try {
      const managed = await importKey({ publicKey: JSON.stringify(jwk), alg });
      return { kid, key: { alg: managed.alg, publicKey: managed.publicKey } };
    } catch (error) {
      if (error instanceof KeyError && error.message === ML_DSA_GATE_MESSAGE) {
        return ML_DSA_UNSUPPORTED;
      }
      return undefined;
    }
  }

  private async fetchBody(): Promise<string> {
    let response: Response;
    try {
      response = await this.doFetch(this.url, {
        signal: AbortSignal.timeout(this.timeoutMs),
        redirect: 'error',
        headers: { accept: 'application/json' },
      });
    } catch (error) {
      throw fetchFailure('JWKS request failed', error);
    }
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      throw fetchFailure(`JWKS request returned HTTP ${response.status}`);
    }
    if (response.body === null) throw fetchFailure('JWKS response has no body');

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > this.maxBytes) {
          void reader.cancel().catch(() => {});
          throw new SizeLimitError('JWKS response exceeds the size limit');
        }
        chunks.push(value);
      }
    } catch (error) {
      if (error instanceof SizeLimitError) throw fetchFailure(error.message);
      throw fetchFailure('JWKS response could not be read', error);
    }
    return Buffer.concat(chunks).toString('utf8');
  }
}
