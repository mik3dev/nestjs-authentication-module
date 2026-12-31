import { randomUUID } from 'node:crypto';
import type { DynamicModule, Logger, Type } from '@nestjs/common';
import { isCookieExtractor, type TokenExtractor } from './verification/extractors';
import type { ModulesContainer } from '@nestjs/core';
import type { SigningAlgorithm } from '@mik3dev/auth-crypto';

/**
 * With `moduleIdGeneratorAlgorithm: 'deep-hash'` Nest identifies a dynamic module by its contents
 * (functions by their source), so two registrations that look alike would be merged in silence
 * before `assertSingleRegistration` could count them. A value of its own keeps them apart; one
 * object imported twice still has one value.
 */
export function distinctRegistration(dynamicModule: DynamicModule): DynamicModule {
  return Object.assign(dynamicModule, { registrationId: randomUUID() });
}

/**
 * The modules are global, so a second registration would silently give modules that import
 * neither whichever one Nest scanned first (possibly the wrong issuer). `ModulesContainer` is
 * per application, so separate apps in one process are unaffected.
 */
export function assertSingleRegistration(modules: ModulesContainer, metatype: Type): void {
  let count = 0;
  for (const module of modules.values()) {
    if (module.metatype === metatype) count += 1;
  }
  if (count > 1) {
    throw new Error(
      `${metatype.name} is registered more than once in this application; register it once (it is global)`,
    );
  }
}

const globalGuardOwners = new WeakMap<ModulesContainer, Type>();

/**
 * Two default-on global guards (issuer + client) would both run on every route, so one of them
 * must opt out. Keyed by the per-application `ModulesContainer`, so separate apps never collide.
 */
export function assertSingleGlobalGuard(
  modules: ModulesContainer,
  metatype: Type,
  enabled: boolean,
): void {
  if (!enabled) return;
  const owner = globalGuardOwners.get(modules);
  if (owner !== undefined && owner !== metatype) {
    throw new Error(
      'AuthenticationModule and AuthenticationClientModule both install the global guard; set globalGuard: false on one of them',
    );
  }
  globalGuardOwners.set(modules, metatype);
}

const warnedCookie = new WeakSet<object>();

/** Cookie extractor with CSRF on but no allowedOrigins: warn once per module instance. */
export function warnCookieWithoutOrigins(
  owner: object,
  extractors: readonly TokenExtractor[] | undefined,
  logger: Logger,
): void {
  if (warnedCookie.has(owner)) return;
  const risky = (extractors ?? []).some(
    e => isCookieExtractor(e) && e.cookie.csrf && e.cookie.allowedOrigins.length === 0,
  );
  if (!risky) return;
  warnedCookie.add(owner);
  logger.warn(
    'Cookie extractor without allowedOrigins: browsers that do not send Sec-Fetch-Site will be refused',
  );
}

const warnedMlDsaCookie = new WeakSet<object>();

/** An ML-DSA-65 issuer key with a cookie extractor: tokens exceed the cookie limit. Once per owner. */
export function warnMlDsaCookie(
  owner: object,
  extractors: readonly TokenExtractor[] | undefined,
  signingAlgs: readonly SigningAlgorithm[],
  logger: Logger,
): void {
  if (warnedMlDsaCookie.has(owner)) return;
  if (!signingAlgs.includes('ML-DSA-65')) return;
  if (!(extractors ?? []).some(isCookieExtractor)) return;
  warnedMlDsaCookie.add(owner);
  logger.warn(
    'ML-DSA-65 access tokens are about 4.7 KB or more, above the 4096-byte cookie limit; prefer the Authorization header',
  );
}
