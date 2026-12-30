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

/**
 * Safe only when every present method (`method`, and Express's `originalMethod` kept when a
 * method-override middleware rewrites it) is safe; none present is not safe. Not a token source:
 * Fastify exposes `method` as a prototype getter, so read it normally.
 */
function isSafeRequest(request: unknown): boolean {
  if (typeof request !== 'object' || request === null) return false;
  const bag = request as Record<string, unknown>;
  const methods = [bag.method, bag.originalMethod].filter(
    (m): m is string => typeof m === 'string',
  );
  return methods.length > 0 && methods.every((m) => SAFE_METHODS.has(m.toUpperCase()));
}

/**
 * CSRF check for cookie-borne tokens and `CsrfGuard`: safe methods (unless `alwaysCheck`), `Sec-Fetch-Site: same-origin`,
 * or an `Origin` exactly equal to an allowed origin. Everything else, including `Origin: null`, fails.
 */
export function passesCsrf(
  request: unknown,
  cfg: CookieExtractor['cookie'],
  opts: { alwaysCheck: boolean },
): boolean {
  if (!cfg.csrf) return true;
  if (!opts.alwaysCheck && isSafeRequest(request)) return true;
  if (ownHeader(request, 'sec-fetch-site') === 'same-origin') return true;
  const origin = ownHeader(request, 'origin');
  return typeof origin === 'string' && cfg.allowedOrigins.includes(origin);
}
