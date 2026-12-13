import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { TokenVerifier } from '../verification/token-verifier';
import { CLIENT_TOKEN_VERIFIER } from '../tokens';
import { authenticate } from './authenticate';

/**
 * Protects resource-server routes with an access token, validated with the
 * client module's keys (local public keys or remote JWKS).
 *
 * @example
 * @UseGuards(JwtClientAuthGuard)
 * @Get('profile')
 * getProfile(@CurrentUser() user: JwtPayload) {}
 */
@Injectable()
export class JwtClientAuthGuard implements CanActivate {
  constructor(@Inject(CLIENT_TOKEN_VERIFIER) private readonly verifier: TokenVerifier) {}

  canActivate(context: ExecutionContext): Promise<boolean> {
    return authenticate(this.verifier, context);
  }
}
