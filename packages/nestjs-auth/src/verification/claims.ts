import { UnauthorizedException } from '@nestjs/common';
import type { JwtPayload } from '../interfaces';

/** JOSE header `typ` of access tokens (RFC 9068), set by the issuer and required by default. */
export const ACCESS_TOKEN_TYP = 'at+jwt';

/**
 * Which claims a verifier requires:
 * - `strict`: `sub` (non-empty string), `exp`, `iat` (numbers) and `jti` (non-empty string),
 *   as this module's issuer sets them.
 * - `generic`: `sub` and `exp` as above; `iat` and `jti` are optional but type-checked when
 *   present (third-party issuers that do not set them). A present `token_use` must be
 *   `'access'`: some third-party issuers (e.g. Cognito) mark refresh or ID tokens only this
 *   way, and generic mode accepts typ `JWT` or no typ.
 */
export type ClaimRule = 'strict' | 'generic';

/**
 * Claims every accepted token must carry. verifyJwt only checks that `sub` and `exp`
 * are present, so their types are checked here, together with `iat` / `jti` per the rule.
 */
export function assertRequiredClaims(
  payload: Record<string, unknown>,
  rule: ClaimRule,
): JwtPayload {
  const optional = rule === 'generic';
  // Own properties only: a polluted prototype must not stand in for a claim the token lacks.
  const iat = Object.hasOwn(payload, 'iat') ? payload.iat : undefined;
  const jti = Object.hasOwn(payload, 'jti') ? payload.jti : undefined;
  if (
    !isNonEmptyString(payload.sub) ||
    // JSON `1e999` parses to Infinity: such a token would never expire.
    !Number.isFinite(payload.exp) ||
    !(Number.isFinite(iat) || (optional && iat === undefined)) ||
    !(isNonEmptyString(jti) || (optional && jti === undefined)) ||
    (optional && payload.token_use !== undefined && payload.token_use !== 'access')
  ) {
    throw new UnauthorizedException('Unauthorized');
  }
  return payload as JwtPayload;
}

function isNonEmptyString(value: unknown): boolean {
  return typeof value === 'string' && value !== '';
}
