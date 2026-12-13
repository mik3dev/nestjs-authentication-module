import { ForbiddenException, UnauthorizedException } from '@nestjs/common';

/** The `WsException` class of `@nestjs/websockets` (an optional peer, never bundled). */
export type WsExceptionClass = new (error: string | object) => Error;

/** Loads the app's own `@nestjs/websockets`; `import()` shares the instance Nest loaded. */
export type WebsocketsLoader = () => Promise<unknown>;

/**
 * Not a declared (peer) dependency: pnpm installs even optional peers in this workspace, and the
 * library must not pull in @nestjs/websockets. The specifier is a variable so the bundler leaves
 * the import alone; it resolves from the app's node_modules when the app uses socket.io.
 */
const WEBSOCKETS_MODULE: string = ['@nestjs', 'websockets'].join('/');

const loadWebsockets: WebsocketsLoader = () => import(WEBSOCKETS_MODULE);

/** The module's `WsException` class, or `undefined` when it is not installed or unusable. */
export async function resolveWsException(
  load: WebsocketsLoader = loadWebsockets,
): Promise<WsExceptionClass | undefined> {
  try {
    const mod = await load();
    const ctor: unknown =
      typeof mod === 'object' && mod !== null && Object.hasOwn(mod, 'WsException')
        ? (mod as { WsException: unknown }).WsException
        : undefined;
    return typeof ctor === 'function' ? (ctor as WsExceptionClass) : undefined;
  } catch {
    return undefined;
  }
}

let cached: Promise<WsExceptionClass | undefined> | undefined;

/**
 * socket.io denial: `BaseWsExceptionFilter` reports only a `WsException` (instanceof) to the
 * client, so 401 / 403 become `WsException('Unauthorized' | 'Forbidden')`. Without
 * `@nestjs/websockets` the HTTP exception is kept. Other errors pass through unchanged.
 */
export async function toWsDenial(error: unknown): Promise<unknown> {
  const message =
    error instanceof UnauthorizedException
      ? 'Unauthorized'
      : error instanceof ForbiddenException
        ? 'Forbidden'
        : undefined;
  if (message === undefined) return error;
  cached ??= resolveWsException();
  const WsException = await cached;
  return WsException ? new WsException(message) : error;
}
