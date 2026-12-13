import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { TokenVerifier } from '../verification/token-verifier';
import { REFRESH_TOKEN_VERIFIER } from '../tokens';
import { authenticate } from './authenticate';

/** Protects the refresh route with a refresh token from the `refresh_token` body field. */
@Injectable()
export class JwtRefreshGuard implements CanActivate {
  constructor(@Inject(REFRESH_TOKEN_VERIFIER) private readonly verifier: TokenVerifier) {}

  canActivate(context: ExecutionContext): Promise<boolean> {
    return authenticate(this.verifier, context);
  }
}
