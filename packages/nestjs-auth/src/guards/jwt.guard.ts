import { Inject, Injectable, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { AuthModuleOptions } from '../interfaces';
import { extractorSet, type TokenVerifier } from '../verification/token-verifier';
import { ACCESS_TOKEN_VERIFIER, AUTH_MODULE_OPTIONS } from '../tokens';
import { runAuthPipeline, type GuardConfig } from './auth.guard';

/**
 * Protects issuer routes and socket.io gateways with an access token. Per-route use: ignores
 * `@Public()`, evaluates `@Roles` / `@Scopes` / `@RequireAmr`.
 */
@Injectable()
export class JwtAuthGuard implements CanActivate {
  private readonly config: GuardConfig;

  constructor(
    @Inject(ACCESS_TOKEN_VERIFIER) verifier: TokenVerifier,
    @Inject(AUTH_MODULE_OPTIONS) options: AuthModuleOptions,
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
