import { ServiceUnavailableException, UnauthorizedException, type Logger } from '@nestjs/common';
import {
  KeysUnavailableError,
  verifyJwt,
  type KeyResolver,
  type VerifyOptions,
} from '@mik3dev/auth-crypto';
import type { JwtPayload } from '../interfaces';
import { assertRequiredClaims, type ClaimRule } from './claims';
import { fromBearerHeader, fromSocketIoHandshake, type TokenExtractor } from './extractors';
import type { TokenRevocationStore } from '../sessions/token-revocation-store';

export type { TokenExtractor } from './extractors';

/** At most one key-resolution log line per window: a store outage must not flood the logs. */
export const KEY_RESOLUTION_LOG_INTERVAL_MS = 30_000;

/** Extractors per transport: socket.io handshakes are only read by the handshake extractor by default. */
export interface ExtractorSet {
  http: readonly TokenExtractor[];
  ws: readonly TokenExtractor[];
}

export function extractorSet(configured?: TokenExtractor[]): ExtractorSet {
  // Copied and frozen: later mutation of the caller's array cannot change guard behaviour.
  const copy = configured === undefined ? undefined : Object.freeze([...configured]);
  return copy
    ? { http: copy, ws: copy }
    : { http: [fromBearerHeader], ws: [fromSocketIoHandshake] };
}

/** A token found in a request, and the extractor that found it. */
export interface ExtractedToken {
  token: string;
  extractor: TokenExtractor;
}

/** The first string an extractor returns, or `undefined` when the request brings no token. */
export function extractToken(
  request: unknown,
  extractors: readonly TokenExtractor[],
): ExtractedToken | undefined {
  for (const extractor of extractors) {
    const token = extractor(request);
    if (typeof token === 'string') return { token, extractor };
  }
  return undefined;
}

/** Verifies and claim-checks one kind of token. Internal: built by the modules. */
export class TokenVerifier {
  private lastResolutionLogAt = Number.NEGATIVE_INFINITY;
  private lastRevocationLogAt = Number.NEGATIVE_INFINITY;

  constructor(
    private readonly resolver: KeyResolver,
    private readonly options: VerifyOptions,
    private readonly rule: ClaimRule,
    private readonly logger: Logger,
    private readonly revocation?: TokenRevocationStore,
    private readonly now: () => number = () => Date.now(),
  ) {}

  /**
   * The validated payload. A token that fails is always the same `UnauthorizedException('Unauthorized')`.
   * When the keys or the denylist cannot be read the token was not checked: it is refused too, but with
   * `ServiceUnavailableException`, so that a client does not throw away a token that may be good.
   */
  async verify(token: string): Promise<JwtPayload> {
    let payload: Record<string, unknown>;
    try {
      payload = await verifyJwt(token, this.resolver, this.options);
    } catch (error) {
      if (!(error instanceof KeysUnavailableError)) throw unauthorized();
      // Fixed message, no details. `JwksUnavailable` is already reported by `onRefreshError`.
      if (causeName(error) === 'KeyResolutionError') this.logKeyResolutionFailure();
      throw unavailable();
    }
    const checked = assertRequiredClaims(payload, this.rule);
    await this.assertNotRevoked(checked);
    return checked;
  }

  /** Denylist check by `jti`; skipped without a store or a `jti` (generic mode). Fails closed. */
  private async assertNotRevoked(payload: JwtPayload): Promise<void> {
    if (this.revocation === undefined || typeof payload.jti !== 'string') return;
    let revoked: boolean;
    try {
      revoked = await this.revocation.isRevoked(payload.jti, this.now());
      // No answer is not "not revoked": a store that returns something else is broken.
      if (typeof revoked !== 'boolean') throw new TypeError('invalid revocation answer');
    } catch {
      this.logRevocationFailure();
      throw unavailable();
    }
    if (revoked) throw unauthorized();
  }

  private logRevocationFailure(): void {
    const now = this.now();
    if (loggedRecently(this.lastRevocationLogAt, now)) return;
    this.lastRevocationLogAt = now;
    this.logger.warn('Revocation check failed');
  }

  private logKeyResolutionFailure(): void {
    const now = this.now();
    if (loggedRecently(this.lastResolutionLogAt, now)) return;
    this.lastResolutionLogAt = now;
    this.logger.warn('Key resolution failed');
  }
}

/** A clock that stepped back (`now < last`) does not count, or the warnings would stop until it catches up. */
export function loggedRecently(last: number, now: number): boolean {
  return now >= last && now - last < KEY_RESOLUTION_LOG_INTERVAL_MS;
}

function causeName(error: Error): unknown {
  return (error.cause as { name?: unknown } | undefined)?.name;
}

function unauthorized(): UnauthorizedException {
  return new UnauthorizedException('Unauthorized');
}

function unavailable(): ServiceUnavailableException {
  return new ServiceUnavailableException('Service Unavailable');
}
