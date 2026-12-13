import { UnauthorizedException, type Logger } from '@nestjs/common';
import { TokenError, verifyJwt, type KeyResolver, type VerifyOptions } from '@mik3dev/auth-crypto';
import type { JwtPayload } from '../interfaces';
import { assertRequiredClaims, type TokenUseRule } from './claims';
import type { TokenExtractor } from './extractors';

export type { TokenExtractor } from './extractors';

/** At most one key-resolution log line per window: a store outage must not flood the logs. */
export const KEY_RESOLUTION_LOG_INTERVAL_MS = 30_000;

/** Extracts, verifies and claim-checks one kind of token. Internal: built by the modules. */
export class TokenVerifier {
  private lastResolutionLogAt = Number.NEGATIVE_INFINITY;

  constructor(
    private readonly resolver: KeyResolver,
    private readonly options: VerifyOptions,
    private readonly rule: TokenUseRule,
    private readonly extract: TokenExtractor,
    private readonly logger: Logger,
    private readonly now: () => number = () => Date.now(),
  ) {}

  /** The validated payload. Every failure is the same `UnauthorizedException('Unauthorized')`. */
  async verify(request: unknown): Promise<JwtPayload> {
    const token = this.extract(request);
    if (token === undefined) throw unauthorized();
    let payload: JwtPayload;
    try {
      payload = await verifyJwt(token, this.resolver, this.options);
    } catch (error) {
      // Only a key-source failure is logged, with a fixed message: the cause describes the token.
      if (isKeyResolutionFailure(error)) this.logKeyResolutionFailure();
      throw unauthorized();
    }
    return assertRequiredClaims(payload, this.rule);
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
