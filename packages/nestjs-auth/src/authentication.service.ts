import { Inject, Injectable } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import type { AuthModuleOptions, ExpiresIn, JwtPayload } from './interfaces';
import { TOKEN_USE_CLAIM, type TokenUse } from './strategies/claims';
import { AUTH_MODULE_OPTIONS } from './tokens';

/** Claims set by the service from its options; caller values are discarded. */
const RESERVED_CLAIMS = ['iss', 'aud', 'exp', 'iat', 'nbf', TOKEN_USE_CLAIM] as const;

/** Issues access and refresh tokens. */
@Injectable()
export class AuthenticationService {
  constructor(
    private readonly jwtService: JwtService,
    @Inject(AUTH_MODULE_OPTIONS) private readonly options: AuthModuleOptions,
  ) {}

  /** Signs a short-lived access token (`token_use: access`). */
  signAccessToken(payload: JwtPayload): Promise<string> {
    return this.sign(payload, 'access', this.options.accessTokenExpiresIn);
  }

  /** Signs a refresh token (`token_use: refresh`), accepted only by `JwtRefreshGuard`. */
  signRefreshToken(payload: JwtPayload): Promise<string> {
    return this.sign(payload, 'refresh', this.options.refreshTokenExpiresIn);
  }

  private sign(payload: JwtPayload, use: TokenUse, expiresIn: ExpiresIn): Promise<string> {
    const claims: Record<string, unknown> = { ...payload, [TOKEN_USE_CLAIM]: use };
    for (const name of RESERVED_CLAIMS) if (name !== TOKEN_USE_CLAIM) delete claims[name];
    return this.jwtService.signAsync(claims, {
      expiresIn,
      algorithm: 'RS256',
      issuer: this.options.issuer,
      audience: this.options.audience,
    });
  }
}
