import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { AuthClientModuleOptions } from '../interfaces';
import { extractorSet, type TokenVerifier } from '../verification/token-verifier';
import { AUTH_CLIENT_OPTIONS, CLIENT_TOKEN_VERIFIER } from '../tokens';
import { runAuthPipeline, type GuardConfig } from './auth.guard';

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
    @Inject(AUTH_CLIENT_OPTIONS) options: AuthClientModuleOptions,
    private readonly reflector: Reflector,
  ) {
    this.config = {
      verifier,
      extractors: extractorSet(options.extractors),
      validateUser: options.validateUser,
      honorPublic: false,
      enabled: true,
    };
  }

  canActivate(context: ExecutionContext): Promise<boolean> {
    return runAuthPipeline(this.config, this.reflector, context);
  }
}
