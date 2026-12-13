import { UnauthorizedException } from '@nestjs/common';
import { verifyJwt, type KeyResolver, type VerifyOptions } from '@mik3dev/auth-crypto';
import type { JwtPayload } from '../interfaces';
import { assertRequiredClaims, type TokenUseRule } from './claims';
import type { TokenExtractor } from './extractors';

export type { TokenExtractor } from './extractors';

/** Extracts, verifies and claim-checks one kind of token. Internal: built by the modules. */
export class TokenVerifier {
  constructor(
    private readonly resolver: KeyResolver,
    private readonly options: VerifyOptions,
    private readonly rule: TokenUseRule,
    private readonly extract: TokenExtractor,
  ) {}

  /** The validated payload. Every failure is the same `UnauthorizedException('Unauthorized')`. */
  async verify(request: unknown): Promise<JwtPayload> {
    const token = this.extract(request);
    if (token === undefined) throw unauthorized();
    let payload: JwtPayload;
    try {
      payload = await verifyJwt(token, this.resolver, this.options);
    } catch {
      // Deliberately not logged or attached: the cause describes the token.
      throw unauthorized();
    }
    return assertRequiredClaims(payload, this.rule);
  }
}

function unauthorized(): UnauthorizedException {
  return new UnauthorizedException('Unauthorized');
}
