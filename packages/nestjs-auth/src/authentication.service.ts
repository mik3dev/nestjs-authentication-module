import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { signJwt, type ExpiresIn, type KeyStore, type SignOptions } from '@mik3dev/auth-crypto';
import type { AuthModuleOptions, JwtPayload } from './interfaces';
import { ACCESS_TOKEN_TYP } from './verification/claims';
import { AUTH_KEY_STORE, AUTH_MODULE_OPTIONS } from './tokens';

/**
 * Claims set by the service (or never issued); caller values are discarded. `token_use` is
 * reserved so a caller cannot mark our tokens the way generic-mode clients deny them.
 */
const RESERVED_CLAIMS = ['iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'token_use'] as const;

/**
 * Header `typ` of refresh JWTs: never an access-token typ, so access guards reject them.
 * Interim, until refresh JWTs are replaced by opaque refresh tokens.
 */
export const REFRESH_TOKEN_TYP = 'refresh+jwt';

/** Issues access and refresh tokens, signed by the key store's active key. */
@Injectable()
export class AuthenticationService {
  constructor(
    @Inject(AUTH_KEY_STORE) private readonly store: KeyStore,
    @Inject(AUTH_MODULE_OPTIONS) private readonly options: AuthModuleOptions,
  ) {}

  /** Signs a short-lived access token (header `typ: at+jwt`, a fresh uuid `jti`). */
  signAccessToken(payload: JwtPayload): Promise<string> {
    return this.sign(payload, this.options.accessTokenExpiresIn, {
      typ: ACCESS_TOKEN_TYP,
      jwtId: randomUUID(),
    });
  }

  /** Signs a refresh token (header `typ: refresh+jwt`), accepted only by `JwtRefreshGuard`. */
  signRefreshToken(payload: JwtPayload): Promise<string> {
    return this.sign(payload, this.options.refreshTokenExpiresIn, {
      typ: REFRESH_TOKEN_TYP,
      jwtId: randomUUID(),
    });
  }

  private async sign(
    payload: JwtPayload,
    expiresIn: ExpiresIn,
    token: Pick<SignOptions, 'typ' | 'jwtId'>,
  ): Promise<string> {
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
    return signJwt(key, claims, {
      issuer: this.options.issuer,
      audience: this.options.audience,
      expiresIn,
      ...token,
    });
  }
}
