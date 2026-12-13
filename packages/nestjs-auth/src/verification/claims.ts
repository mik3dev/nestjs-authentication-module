import { UnauthorizedException } from '@nestjs/common';
import type { JwtPayload } from '../interfaces';

/** Claim distinguishing access from refresh tokens issued by this module. */
export const TOKEN_USE_CLAIM = 'token_use';
export type TokenUse = 'access' | 'refresh';

/**
 * Which `token_use` a verifier accepts:
 * - `access` / `refresh`: exactly that value (tokens from our own issuer).
 * - `not-refresh`: anything except `refresh` (resource servers that may also
 *   accept tokens from third-party issuers, which do not set the claim).
 */
export type TokenUseRule = TokenUse | 'not-refresh';

/**
 * Claims every accepted token must carry. verifyJwt only checks that `sub` and `exp`
 * are present, so their types are checked here, together with the `token_use` rule.
 */
export function assertRequiredClaims(payload: JwtPayload, rule: TokenUseRule): JwtPayload {
  if (
    typeof payload.sub !== 'string' ||
    payload.sub === '' ||
    typeof payload.exp !== 'number' ||
    !tokenUseAllowed(payload[TOKEN_USE_CLAIM], rule)
  ) {
    throw new UnauthorizedException('Unauthorized');
  }
  return payload;
}

function tokenUseAllowed(value: unknown, rule: TokenUseRule): boolean {
  return rule === 'not-refresh' ? value !== 'refresh' : value === rule;
}
