import {
  ForbiddenException,
  UnauthorizedException,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import type { Reflector } from '@nestjs/core';
import type { AuthModuleOptions, JwtPayload } from '../interfaces';
import { isCookieExtractor } from '../verification/extractors';
import { passesCsrf } from '../verification/csrf';
import type { TokenExtractor } from '../verification/extractors';
import { extractorSet, type ExtractorSet, type TokenVerifier } from '../verification/token-verifier';
import { isAuthorized, isPublic, readRequirements } from './authorize';
import { clearStaleSocketUser, resolveTarget } from './context';

/** The only slice of the module options the guards need (never keys or stores). */
export interface GuardSettings {
  extractors: ExtractorSet;
  validateUser?: AuthModuleOptions['validateUser'];
}

export function guardSettings(o: {
  extractors?: TokenExtractor[];
  validateUser?: AuthModuleOptions['validateUser'];
}): GuardSettings {
  return { extractors: extractorSet(o.extractors), validateUser: o.validateUser };
}

export interface GuardConfig {
  verifier: TokenVerifier;
  extractors: ExtractorSet;
  validateUser?: AuthModuleOptions['validateUser'];
  honorPublic: boolean;
  enabled: boolean;
}

const unauthorized = () => new UnauthorizedException('Unauthorized');
const forbidden = () => new ForbiddenException('Forbidden');

async function resolveUser(
  validateUser: GuardConfig['validateUser'],
  payload: JwtPayload,
  context: ExecutionContext,
): Promise<unknown> {
  if (validateUser === undefined) return payload;
  const result = await validateUser(payload, context);
  if (result === true) return payload;
  if (result === null || result === undefined || result === false) throw unauthorized();
  if (typeof result === 'object' && !Array.isArray(result)) return result;
  throw new Error('validateUser must return an object, true, or a falsy value');
}

/** Spec 4.1 pipeline: enabled, public, target, verify, CSRF, validateUser, authorize, set user. */
export async function runAuthPipeline(
  cfg: GuardConfig,
  reflector: Reflector,
  context: ExecutionContext,
): Promise<true> {
  if (!cfg.enabled) return true;
  clearStaleSocketUser(context);
  const requirements = readRequirements(reflector, context);
  // Fail closed: @Public (possibly inherited from a base class) never lifts explicit requirements.
  const requiresAuth = Object.keys(requirements).length > 0;
  if (cfg.honorPublic && !requiresAuth && isPublic(reflector, context)) return true;
  const target = resolveTarget(context);
  if (!target) throw unauthorized();
  const { payload, extractor } = await cfg.verifier.verify(
    target.request,
    target.kind === 'ws' ? cfg.extractors.ws : cfg.extractors.http,
  );
  if (
    isCookieExtractor(extractor) &&
    !passesCsrf(target.request, extractor.cookie, { alwaysCheck: target.csrfAlwaysCheck })
  ) {
    throw forbidden();
  }
  const user = await resolveUser(cfg.validateUser, payload, context);
  if (!isAuthorized(payload, requirements)) throw forbidden();
  target.setUser(user);
  return true;
}

/** Default-on guard: honors `@Public()`. Constructed by the module in a factory, not by class DI. */
export class GlobalAuthGuard implements CanActivate {
  constructor(
    private readonly config: GuardConfig,
    private readonly reflector: Reflector,
  ) {}

  canActivate(context: ExecutionContext): Promise<boolean> {
    return runAuthPipeline(this.config, this.reflector, context);
  }
}
