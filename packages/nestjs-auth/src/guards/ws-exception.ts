import {
  ForbiddenException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';

/** The `WsException` class of `@nestjs/websockets` (an optional peer, loaded lazily). */
export type WsExceptionClass = new (error: string | object) => Error;

/** Loads the app's `@nestjs/websockets`; `import()` shares the instance Nest loaded. */
export type WebsocketsLoader = () => Promise<unknown>;

const loadWebsockets: WebsocketsLoader = () => import('@nestjs/websockets');

function ownProp(source: unknown, key: string): unknown {
  return typeof source === 'object' && source !== null && Object.hasOwn(source, key)
    ? (source as Record<string, unknown>)[key]
    : undefined;
}

/** The module's `WsException` class, or `undefined` when it is not installed or unusable. */
export async function resolveWsException(
  load: WebsocketsLoader = loadWebsockets,
): Promise<WsExceptionClass | undefined> {
  try {
    const mod = await load();
    // A CJS build (Nest 11) imported from ESM may expose its exports only on `default`.
    const ctor = ownProp(mod, 'WsException') ?? ownProp(ownProp(mod, 'default'), 'WsException');
    return typeof ctor === 'function' ? (ctor as WsExceptionClass) : undefined;
  } catch {
    return undefined;
  }
}

let cached: Promise<WsExceptionClass | undefined> | undefined;

function denialMessage(error: unknown): string | undefined {
  if (error instanceof UnauthorizedException) return 'Unauthorized';
  if (error instanceof ForbiddenException) return 'Forbidden';
  if (error instanceof ServiceUnavailableException) return 'Service Unavailable';
  return undefined;
}

/**
 * socket.io denial: `BaseWsExceptionFilter` reports only a `WsException` (instanceof) to the
 * client, so 401 / 403 / 503 become a `WsException` with the message `Unauthorized`, `Forbidden` or
 * `Service Unavailable`. Without `@nestjs/websockets` the HTTP exception is kept. Other errors pass
 * through unchanged.
 */
export async function toWsDenial(
  error: unknown,
  resolve: () => Promise<WsExceptionClass | undefined> = cachedWsException,
): Promise<unknown> {
  const message = denialMessage(error);
  if (message === undefined) return error;
  const WsException = await resolve();
  return WsException ? new WsException(message) : error;
}

function cachedWsException(): Promise<WsExceptionClass | undefined> {
  cached ??= resolveWsException();
  return cached;
}
