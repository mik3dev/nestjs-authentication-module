import { UnauthorizedException, type Logger } from '@nestjs/common';
import { TokenError, verifyJwt, type KeyResolver, type VerifyOptions } from '@mik3dev/auth-crypto';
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

/** Extracts, verifies and claim-checks one kind of token. Internal: built by the modules. */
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
   * The validated payload and the extractor that found the token (first string wins).
   * Every failure is the same `UnauthorizedException('Unauthorized')`.
   */
  async verify(
    request: unknown,
    extractors: readonly TokenExtractor[],
  ): Promise<{ payload: JwtPayload; extractor: TokenExtractor }> {
    let token: string | undefined;
    let extractor: TokenExtractor | undefined;
    for (const candidate of extractors) {
      const found = candidate(request);
      if (typeof found === 'string') {
        token = found;
        extractor = candidate;
        break;
      }
    }
    if (token === undefined || extractor === undefined) throw unauthorized();
    let payload: Record<string, unknown>;
    try {
      payload = await verifyJwt(token, this.resolver, this.options);
    } catch (error) {
      // Only a key-source failure is logged, with a fixed message: the cause describes the token.
      if (isKeyResolutionFailure(error)) this.logKeyResolutionFailure();
      throw unauthorized();
    }
    const checked = assertRequiredClaims(payload, this.rule);
    await this.assertNotRevoked(checked);
    return { payload: checked, extractor };
  }

  /** Denylist check by `jti`; skipped without a store or a `jti` (generic mode). Fails closed. */
  private async assertNotRevoked(payload: JwtPayload): Promise<void> {
    if (this.revocation === undefined || typeof payload.jti !== 'string') return;
    let revoked: boolean;
    try {
      revoked = await this.revocation.isRevoked(payload.jti, this.now());
    } catch {
      this.logRevocationFailure();
      throw unauthorized();
    }
    if (revoked) throw unauthorized();
  }

  private logRevocationFailure(): void {
    const now = this.now();
    if (now - this.lastRevocationLogAt < KEY_RESOLUTION_LOG_INTERVAL_MS) return;
    this.lastRevocationLogAt = now;
    this.logger.warn('Revocation check failed');
  }

  private logKeyResolutionFailure(): void {
    const now = this.now();
    if (now - this.lastResolutionLogAt < KEY_RESOLUTION_LOG_INTERVAL_MS) return;
    this.lastResolutionLogAt = now;
    this.logger.warn('Key resolution failed');
  }
}

/** A resolver (key store) failure; `JwksUnavailable` is already reported by `onRefreshError`. */
function isKeyResolutionFailure(error: unknown): boolean {
  return (
    error instanceof TokenError &&
    (error.cause as { name?: unknown } | undefined)?.name === 'KeyResolutionError'
  );
}

function unauthorized(): UnauthorizedException {
  return new UnauthorizedException('Unauthorized');
}
