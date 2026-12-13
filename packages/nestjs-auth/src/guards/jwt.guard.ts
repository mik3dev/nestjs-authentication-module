import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { TokenVerifier } from '../verification/token-verifier';
import { ACCESS_TOKEN_VERIFIER } from '../tokens';
import { authenticate } from './authenticate';

/** Protects issuer routes with an access token (`Authorization: Bearer`). */
@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(@Inject(ACCESS_TOKEN_VERIFIER) private readonly verifier: TokenVerifier) {}

  canActivate(context: ExecutionContext): Promise<boolean> {
    return authenticate(this.verifier, context);
  }
}
