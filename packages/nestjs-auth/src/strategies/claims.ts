import { UnauthorizedException } from '@nestjs/common';
import type { JwtPayload } from '../interfaces';

/** Claim distinguishing access from refresh tokens issued by this module. */
export const TOKEN_USE_CLAIM = 'token_use';
export type TokenUse = 'access' | 'refresh';

/**
 * Which `token_use` a strategy accepts:
 * - `access` / `refresh`: exactly that value (tokens from our own issuer).
 * - `not-refresh`: anything except `refresh` (resource servers that may also
 *   accept tokens from third-party issuers, which do not set the claim).
 */
export type TokenUseRule = TokenUse | 'not-refresh';

/**
 * Claims every accepted token must carry. passport-jwt verifies `exp` only
 * when present, so a token without it would never expire.
 */
export function assertRequiredClaims(
  payload: JwtPayload | undefined,
  rule: TokenUseRule,
): JwtPayload {
  if (
    !payload ||
    typeof payload.sub !== 'string' ||
    payload.sub === '' ||
    typeof payload.exp !== 'number' ||
    !tokenUseAllowed(payload[TOKEN_USE_CLAIM], rule)
  ) {
    throw new UnauthorizedException('Invalid token claims');
  }
  return payload;
}

function tokenUseAllowed(value: unknown, rule: TokenUseRule): boolean {
  return rule === 'not-refresh' ? value !== 'refresh' : value === rule;
}
