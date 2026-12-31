import { findUnknownOption, isOptionsObject, quoteOption } from '../unknown-options';

/** Pulls the raw token out of a request; `undefined` when there is none. */
export type TokenExtractor = (request: unknown) => string | undefined;

/** RFC 6750 b64token after exactly one space; anything else (two tokens, padding) is no token. */
const BEARER = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i;

/** Node exposes `headers` through a prototype getter. */
function container(request: unknown, name: 'headers' | 'auth'): object | undefined {
  if (typeof request !== 'object' || request === null) return undefined;
  const value: unknown = (request as Record<string, unknown>)[name];
  return typeof value === 'object' && value !== null ? value : undefined;
}

/** Own properties only, so a polluted prototype can never supply a token. */
function own(source: object | undefined, name: string): unknown {
  return source !== undefined && Object.hasOwn(source, name)
    ? (source as Record<string, unknown>)[name]
    : undefined;
}

/** `Authorization: Bearer <jwt>`, case-insensitive scheme. A header array is rejected. */
export const fromBearerHeader: TokenExtractor = request => {
  const header = own(container(request, 'headers'), 'authorization');
  if (typeof header !== 'string') return undefined;
  return BEARER.exec(header)?.[1];
};

/** RFC 6750 b64token, the charset allowed for cookie and handshake token values. */
const TOKEN_VALUE = /^[A-Za-z0-9\-._~+/]+=*$/;

/** RFC 6265 cookie-name (`token`). */
const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/** Options for `fromCookie`. Unknown options are rejected. */
export interface CookieExtractorOptions {
  /** Exact origins (`https://app.example`) whose requests may carry the cookie. */
  allowedOrigins?: string[];
  /** CSRF origin check for cookie-borne tokens; default true. */
  csrf?: boolean;
}

/** The type makes a missing or extra name a compile error. */
const COOKIE_OPTIONS: Record<keyof CookieExtractorOptions, true> = {
  allowedOrigins: true,
  csrf: true,
};

/**
 * A `TokenExtractor` that reads a cookie; the guard uses `cookie` to know the token is cookie-borne.
 * Internal, but a plain property on purpose: a `WeakMap` or a symbol of this module would miss an
 * extractor made by another copy of it (ESM next to CJS), and the CSRF check would be skipped.
 */
export interface CookieExtractor extends TokenExtractor {
  /** Cookie settings the guard reads. */
  readonly cookie: {
    /** Whether the CSRF origin check applies. */
    readonly csrf: boolean;
    /** Normalised origins allowed to send the cookie. */
    readonly allowedOrigins: readonly string[];
  };
}

/** Checks and freezes the own `allowedOrigins` of the options; a missing list is empty. */
export function parseOrigins(options: { allowedOrigins?: string[] }): readonly string[] {
  const origins = own(options, 'allowedOrigins');
  if (origins === undefined) return Object.freeze([]);
  if (!Array.isArray(origins)) throw new Error('invalid allowed origin');
  // `Array.from` turns the holes of a sparse list into `undefined`, which is refused; `map` skips them.
  return Object.freeze(Array.from(origins as string[], normalizeOrigin));
}

function normalizeOrigin(origin: string): string {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new Error('invalid allowed origin');
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.origin !== origin ||
    // `https://*.example.com` is a valid URL, but it would never match: origins are compared exactly.
    origin.includes('*')
  ) {
    throw new Error('invalid allowed origin');
  }
  return origin;
}

/**
 * Reads a single cookie from `headers.cookie`. `request.cookies` is never used (no cookie-parser
 * dependency, same behaviour on Express and Fastify). Zero or duplicate cookies of that name give no token.
 */
export function fromCookie(name: string, options: CookieExtractorOptions = {}): TokenExtractor {
  if (typeof name !== 'string' || !COOKIE_NAME.test(name)) throw new Error('invalid cookie name');
  if (!isOptionsObject(options)) throw new Error('invalid cookie options');
  const unknown = findUnknownOption(options, COOKIE_OPTIONS);
  if (unknown !== undefined) throw new Error(`unknown cookie option${quoteOption(unknown)}`);
  const allowedOrigins = parseOrigins(options);
  const cookie = Object.freeze({ csrf: own(options, 'csrf') !== false, allowedOrigins });

  const extract: TokenExtractor = request => {
    const header = own(container(request, 'headers'), 'cookie');
    if (typeof header !== 'string') return undefined;
    const values: string[] = [];
    for (const part of header.split(';')) {
      const pair = part.trim();
      const eq = pair.indexOf('=');
      if (eq > 0 && pair.slice(0, eq) === name) values.push(pair.slice(eq + 1));
    }
    const [value] = values;
    return values.length === 1 && value !== undefined && TOKEN_VALUE.test(value) ? value : undefined;
  };
  return Object.assign(extract, { cookie }) satisfies CookieExtractor;
}

export function isCookieExtractor(extractor: TokenExtractor): extractor is CookieExtractor {
  const cookie = (extractor as Partial<CookieExtractor>).cookie;
  return typeof cookie === 'object' && cookie !== null;
}

/** socket.io handshake: `auth.token`, else the `Authorization: Bearer` header of the handshake. */
export const fromSocketIoHandshake: TokenExtractor = handshake => {
  if (typeof handshake === 'object' && handshake !== null) {
    const auth = own(container(handshake, 'auth'), 'token');
    if (typeof auth === 'string' && TOKEN_VALUE.test(auth)) return auth;
  }
  return fromBearerHeader(handshake);
};
