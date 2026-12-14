import type { Logger, Type } from '@nestjs/common';
import type { ModulesContainer } from '@nestjs/core';
import { IS_PUBLIC_KEY } from './decorators/metadata-keys';
import { JwtAuthGuard } from './guards/jwt.guard';
import { JwtClientAuthGuard } from './guards/jwt-client.guard';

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
    const major = typeof version === 'string' ? Number.parseInt(version, 10) : Number.NaN;
    return Number.isFinite(major) ? major : undefined;
  } catch {
    return undefined;
  }
}

const AUTH_GUARDS: readonly Type[] = [JwtAuthGuard, JwtClientAuthGuard];

/** True for this library's guard classes, their subclasses, or instances of either. */
function isAuthGuard(guard: unknown): boolean {
  return AUTH_GUARDS.some(
    auth =>
      guard === auth ||
      guard instanceof auth ||
      (typeof guard === 'function' && guard.prototype instanceof auth),
  );
}

/** Only this library's guards authenticate: a throttler or logging guard does not count. */
function hasAuthGuard(target: object): boolean {
  const guards: unknown = Reflect.getMetadata(GUARDS_METADATA, target);
  return Array.isArray(guards) && guards.some(isAuthGuard);
}

/** Message handlers Nest binds: string-named methods, most-derived definition per name. */
function messageHandlers(gateway: Type): object[] {
  const seen = new Set<string>();
  const handlers: object[] = [];
  for (
    let proto: object | null = gateway.prototype as object;
    proto && proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto) as object | null
  ) {
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (seen.has(name)) continue;
      seen.add(name);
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

/** A gateway with a handler that is neither `@Public()` nor behind this library's guard. */
function isUnguarded(gateway: Type): boolean {
  if (hasAuthGuard(gateway) || Reflect.getMetadata(IS_PUBLIC_KEY, gateway) === true) return false;
  return messageHandlers(gateway).some(
    handler => !hasAuthGuard(handler) && Reflect.getMetadata(IS_PUBLIC_KEY, handler) !== true,
  );
}

const warnedGateways = new WeakSet<ModulesContainer>();

/**
 * Nest 11 never runs global guards (APP_GUARD) on WebSocket gateways: its SocketModule builds
 * the guards context without the app config. Warn once per application, naming each gateway
 * with a message handler that is neither `@Public()` nor behind `JwtAuthGuard` /
 * `JwtClientAuthGuard` (class or method `@UseGuards`). An unreadable version warns too: a
 * missing warning is the unsafe outcome.
 */
export function warnUnguardedGateways(
  modules: ModulesContainer,
  nestMajor: number | undefined,
  logger: Logger,
): void {
  if ((nestMajor !== undefined && nestMajor >= 12) || warnedGateways.has(modules)) return;
  const names = new Set<string>();
  for (const module of modules.values()) {
    for (const wrapper of module.providers.values()) {
      const gateway = wrapper.metatype as Type | null | undefined;
      if (typeof gateway !== 'function') continue;
      if (Reflect.getMetadata(GATEWAY_METADATA, gateway) !== true) continue;
      if (isUnguarded(gateway)) names.add(gateway.name);
    }
  }
  if (names.size === 0) return;
  warnedGateways.add(modules);
  const why =
    nestMajor === undefined
      ? 'Could not read the @nestjs/core version; NestJS 11 does not run global guards on WebSocket gateways'
      : 'NestJS 11 does not run global guards on WebSocket gateways';
  logger.warn(
    `${why}, so these handlers are not authenticated: ${[...names].join(', ')}. Add @UseGuards(JwtAuthGuard) (or JwtClientAuthGuard) to each gateway, or mark public handlers @Public()`,
  );
}
