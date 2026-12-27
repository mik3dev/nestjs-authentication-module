import {
  ForbiddenException,
  HttpException,
  UnauthorizedException,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import type { Reflector } from '@nestjs/core';
import type { AuthModuleOptions, JwtPayload } from '../interfaces';
import { isCookieExtractor } from '../verification/extractors';
import { passesCsrf } from '../verification/csrf';
import type { TokenExtractor } from '../verification/extractors';
import {
  extractorSet,
  extractToken,
  type ExtractedToken,
  type ExtractorSet,
  type TokenVerifier,
} from '../verification/token-verifier';
import { authWith, isAuthorized, isPublic, readRequirements, type Requirements } from './authorize';
import type { AuthModuleKind } from '../decorators/metadata-keys';
import { forgetSocketUser, resolveTarget, type AuthTarget } from './context';
import { toWsDenial } from './ws-exception';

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
  /** Global guard only: honors `@Public()` and skips routes marked for the other module. */
  honorPublic: boolean;
  enabled: boolean;
  /** The module this guard belongs to. */
  module: AuthModuleKind;
}

/**
 * RFC 6750 section 3: a 401 carries a challenge, `Bearer` needs at least one parameter, and a
 * request without a token gets no error code. The realm is a fixed name, never an option's value.
 */
const CHALLENGE_NO_TOKEN = 'Bearer realm="api"';
const CHALLENGE_REFUSED = `${CHALLENGE_NO_TOKEN}, error="invalid_token"`;

const unauthorized = () => new UnauthorizedException('Unauthorized');
const forbidden = () => new ForbiddenException('Forbidden');

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) deepFreeze((value as Record<PropertyKey, unknown>)[key]);
  }
  return value;
}

async function resolveUser(
  validateUser: GuardConfig['validateUser'],
  payload: JwtPayload,
  context: ExecutionContext,
): Promise<unknown> {
  if (validateUser === undefined) return payload;
  // A frozen copy: validateUser cannot change what authorization reads from the payload.
  const result = await validateUser(deepFreeze(structuredClone(payload)), context);
  if (result === true) return payload;
  if (result === null || result === undefined || result === false) throw unauthorized();
  if (typeof result === 'object' && !Array.isArray(result)) return result;
  throw new Error('validateUser must return an object, true, or a falsy value');
}

/**
 * Spec 4.1 pipeline: enabled, marker, public, target, verify, CSRF, validateUser, authorize,
 * set user. socket.io: a failure drops a user this library set earlier on the socket (never
 * before verifying, never an app-set user) and is rethrown as a `WsException` when available.
 */
export async function runAuthPipeline(
  cfg: GuardConfig,
  reflector: Reflector,
  context: ExecutionContext,
): Promise<true> {
  if (!cfg.enabled) return true;
  if (context.getType<string>() !== 'ws') return authenticate(cfg, reflector, context);
  try {
    return await authenticate(cfg, reflector, context);
  } catch (error) {
    forgetSocketUser(context);
    throw await toWsDenial(error);
  }
}

async function authenticate(
  cfg: GuardConfig,
  reflector: Reflector,
  context: ExecutionContext,
): Promise<true> {
  const marker = authWith(reflector, context);
  // The other module's per-route guard (added by the marker) authenticates this route.
  if (cfg.honorPublic && marker !== undefined && marker !== cfg.module) return true;
  const requirements = readRequirements(reflector, context);
  // Fail closed: @Public (possibly inherited from a base class) never lifts explicit requirements.
  const requiresAuth = marker !== undefined || Object.keys(requirements).length > 0;
  if (cfg.honorPublic && !requiresAuth && isPublic(reflector, context)) return true;
  const target = resolveTarget(context);
  if (!target) throw unauthorized();
  const found = extractToken(
    target.request,
    target.kind === 'ws' ? cfg.extractors.ws : cfg.extractors.http,
  );
  if (found === undefined) {
    target.challenge?.(CHALLENGE_NO_TOKEN);
    throw unauthorized();
  }
  try {
    return await checkToken(cfg, context, target, requirements, found);
  } catch (error) {
    if (error instanceof HttpException && error.getStatus() === 401) target.challenge?.(CHALLENGE_REFUSED);
    throw error;
  }
}

/** Verify, CSRF, validateUser, authorize, set user. */
async function checkToken(
  cfg: GuardConfig,
  context: ExecutionContext,
  target: AuthTarget,
  requirements: Requirements,
  { token, extractor }: ExtractedToken,
): Promise<true> {
  const payload = await cfg.verifier.verify(token);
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
