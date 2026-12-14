import type { Logger, Type } from '@nestjs/common';
import { isCookieExtractor, type TokenExtractor } from './verification/extractors';
import type { ModulesContainer } from '@nestjs/core';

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

// Metadata keys written by @nestjs/websockets and @nestjs/common (stable across 11 and 12).
const GATEWAY_METADATA = 'websockets:is_gateway';
const MESSAGE_MAPPING_METADATA = 'websockets:message_mapping';
const GUARDS_METADATA = '__guards__';

/** Major version of the `@nestjs/core` this library runs against; undefined when unreadable. */
export async function nestCoreMajor(): Promise<number | undefined> {
  try {
    const pkg = (await import('@nestjs/core/package.json', { with: { type: 'json' } })) as {
      default?: { version?: unknown };
    };
    const version = pkg.default?.version;
    return typeof version === 'string' ? Number.parseInt(version, 10) : undefined;
  } catch {
    return undefined;
  }
}

const hasGuards = (target: object): boolean => {
  const guards: unknown = Reflect.getMetadata(GUARDS_METADATA, target);
  return Array.isArray(guards) && guards.length > 0;
};

/** Message handlers of a gateway class, through its prototype chain. */
function messageHandlers(gateway: Type): object[] {
  const handlers: object[] = [];
  for (
    let proto = gateway.prototype;
    proto && proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto)
  ) {
    for (const name of Object.getOwnPropertyNames(proto)) {
      const value = Object.getOwnPropertyDescriptor(proto, name)?.value as unknown;
      if (
        typeof value === 'function' &&
        Reflect.getMetadata(MESSAGE_MAPPING_METADATA, value) === true
      ) {
        handlers.push(value);
      }
    }
  }
  return handlers;
}

const warnedGateways = new WeakSet<ModulesContainer>();

/**
 * Nest 11 never runs global guards (APP_GUARD) on WebSocket gateways: its SocketModule builds
 * the guards context without the app config. Warn once per application, naming each gateway
 * with a message handler that has no guard of its own (class or method `@UseGuards`).
 */
export function warnUnguardedGateways(
  modules: ModulesContainer,
  nestMajor: number | undefined,
  logger: Logger,
): void {
  if (nestMajor === undefined || nestMajor >= 12 || warnedGateways.has(modules)) return;
  const names = new Set<string>();
  for (const module of modules.values()) {
    for (const wrapper of module.providers.values()) {
      const gateway = wrapper.metatype as Type | null | undefined;
      if (typeof gateway !== 'function' || Reflect.getMetadata(GATEWAY_METADATA, gateway) !== true)
        continue;
      if (hasGuards(gateway)) continue;
      if (messageHandlers(gateway).some(handler => !hasGuards(handler))) names.add(gateway.name);
    }
  }
  if (names.size === 0) return;
  warnedGateways.add(modules);
  logger.warn(
    `NestJS 11 does not run global guards on WebSocket gateways, so these handlers are not authenticated: ${[...names].join(', ')}. Add @UseGuards(JwtAuthGuard) (or JwtClientAuthGuard) to each gateway, or ignore this if it is public on purpose`,
  );
}
