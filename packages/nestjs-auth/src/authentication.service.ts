import { Inject, Injectable } from '@nestjs/common';
import { signJwt, type ExpiresIn, type KeyStore } from '@mik3dev/auth-crypto';
import type { AuthModuleOptions, JwtPayload } from './interfaces';
import { TOKEN_USE_CLAIM, type TokenUse } from './verification/claims';
import { AUTH_KEY_STORE, AUTH_MODULE_OPTIONS } from './tokens';

/** Claims set by the service from its options; caller values are discarded. */
const RESERVED_CLAIMS = ['iss', 'aud', 'exp', 'iat', 'nbf', TOKEN_USE_CLAIM] as const;

/** Issues access and refresh tokens, signed by the key store's active key. */
@Injectable()
export class AuthenticationService {
  constructor(
    @Inject(AUTH_KEY_STORE) private readonly store: KeyStore,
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

  private async sign(payload: JwtPayload, use: TokenUse, expiresIn: ExpiresIn): Promise<string> {
    // Verifiers reject tokens without a usable sub, so never issue one.
    if (typeof payload?.sub !== 'string' || payload.sub === '') {
      throw new Error('payload.sub must be a non-empty string');
    }
    const claims: Record<string, unknown> = Object.fromEntries(
      Object.entries(payload).filter(
        ([name]) => !(RESERVED_CLAIMS as readonly string[]).includes(name),
      ),
    );
    const key = await this.store.getActiveSigningKey();
    return signJwt(
      key,
      { ...claims, [TOKEN_USE_CLAIM]: use },
      { issuer: this.options.issuer, audience: this.options.audience, expiresIn },
    );
  }
}
