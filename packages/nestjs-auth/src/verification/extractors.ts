/** Pulls the raw token out of a request; `undefined` when there is none. */
export type TokenExtractor = (request: unknown) => string | undefined;

/** RFC 6750 b64token after exactly one space; anything else (two tokens, padding) is no token. */
const BEARER = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i;

/** Node exposes `headers` through a prototype getter. */
function container(request: unknown, name: 'headers'): object | undefined {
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
