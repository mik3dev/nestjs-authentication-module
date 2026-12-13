import type { CookieExtractor } from './extractors';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function ownHeader(request: unknown, name: string): unknown {
  if (typeof request !== 'object' || request === null) return undefined;
  const headers: unknown = (request as Record<string, unknown>).headers;
  if (typeof headers !== 'object' || headers === null || !Object.hasOwn(headers, name)) {
    return undefined;
  }
  return (headers as Record<string, unknown>)[name];
}

function ownMethod(request: unknown): string | undefined {
  // Not a token source: Fastify exposes `method` as a prototype getter, so read it normally.
  if (typeof request !== 'object' || request === null) return undefined;
  const method = (request as Record<string, unknown>).method;
  return typeof method === 'string' ? method.toUpperCase() : undefined;
}

/**
 * CSRF check for cookie-borne tokens: safe methods (unless `alwaysCheck`), `Sec-Fetch-Site: same-origin`,
 * or an `Origin` exactly equal to an allowed origin. Everything else, including `Origin: null`, fails.
 */
export function passesCsrf(
  request: unknown,
  cfg: CookieExtractor['cookie'],
  opts: { alwaysCheck: boolean },
): boolean {
  if (!cfg.csrf) return true;
  const method = ownMethod(request);
  if (!opts.alwaysCheck && method !== undefined && SAFE_METHODS.has(method)) return true;
  if (ownHeader(request, 'sec-fetch-site') === 'same-origin') return true;
  const origin = ownHeader(request, 'origin');
  return typeof origin === 'string' && cfg.allowedOrigins.includes(origin);
}
