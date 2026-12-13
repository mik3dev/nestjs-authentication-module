import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { TokenVerifier } from '../verification/token-verifier';
import { CLIENT_GUARD_CONFIG, CLIENT_TOKEN_VERIFIER } from '../tokens';
import { runAuthPipeline, type GuardConfig, type GuardSettings } from './auth.guard';

/**
 * Protects resource-server routes and socket.io gateways with an access token, validated with
 * the client module's keys (local public keys or remote JWKS). Per-route use: ignores
 * `@Public()`, evaluates `@Roles` / `@Scopes` / `@RequireAmr`.
 *
 * @example
 * @UseGuards(JwtClientAuthGuard)
 * @Get('profile')
 * getProfile(@CurrentUser() user: JwtPayload) {}
 */
@Injectable()
export class JwtClientAuthGuard implements CanActivate {
  private readonly config: GuardConfig;

  constructor(
    @Inject(CLIENT_TOKEN_VERIFIER) verifier: TokenVerifier,
    @Inject(CLIENT_GUARD_CONFIG) settings: GuardSettings,
    private readonly reflector: Reflector,
  ) {
    this.config = {
      verifier,
      ...settings,
      honorPublic: false,
      enabled: true,
      module: 'client',
    };
  }

  canActivate(context: ExecutionContext): Promise<boolean> {
    return runAuthPipeline(this.config, this.reflector, context);
  }
}
