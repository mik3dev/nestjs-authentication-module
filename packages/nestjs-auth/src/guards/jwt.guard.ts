import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { TokenVerifier } from '../verification/token-verifier';
import { ACCESS_TOKEN_VERIFIER, ISSUER_GUARD_CONFIG } from '../tokens';
import { runAuthPipeline, type GuardConfig, type GuardSettings } from './auth.guard';

/**
 * Protects issuer routes and socket.io gateways with an access token. Per-route use: ignores
 * `@Public()`, evaluates `@Roles` / `@Scopes` / `@RequireAmr`.
 */
@Injectable()
export class JwtAuthGuard implements CanActivate {
  private readonly config: GuardConfig;

  constructor(
    @Inject(ACCESS_TOKEN_VERIFIER) verifier: TokenVerifier,
    @Inject(ISSUER_GUARD_CONFIG) settings: GuardSettings,
    private readonly reflector: Reflector,
  ) {
    this.config = {
      verifier,
      ...settings,
      honorPublic: false,
      enabled: true,
      module: 'issuer',
    };
  }

  canActivate(context: ExecutionContext): Promise<boolean> {
    return runAuthPipeline(this.config, this.reflector, context);
  }
}
