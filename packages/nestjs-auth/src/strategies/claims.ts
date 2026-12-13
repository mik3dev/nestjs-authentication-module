import { UnauthorizedException } from '@nestjs/common';
import type { JwtPayload } from '../interfaces';

/**
 * Claims every accepted token must carry. passport-jwt verifies `exp` only
 * when present, so a token without it would never expire.
 */
export function assertRequiredClaims(payload: JwtPayload | undefined): JwtPayload {
  if (
    !payload ||
    typeof payload.sub !== 'string' ||
    payload.sub === '' ||
    typeof payload.exp !== 'number'
  ) {
    throw new UnauthorizedException('Invalid token claims');
  }
  return payload;
}
