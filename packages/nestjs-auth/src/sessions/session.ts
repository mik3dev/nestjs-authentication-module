import { createHash, randomBytes } from 'node:crypto';
import { findUnknownOption, quoteOption } from '../unknown-options';
import type { SessionData } from './refresh-token-store';

/** What the app knows about a login when it calls `issueSession`. */
export interface IssueSessionOptions {
  /** Authentication methods (RFC 8176), e.g. `['pwd']` or `['pwd', 'otp']`. Non-empty. */
  amr: string[];
  /** Original authentication time, epoch seconds. Default: now. */
  authTimeSec?: number;
  /** OAuth scope: a space-delimited string, or a list joined with spaces. */
  scope?: string | string[];
  /** Roles carried in the `roles` claim. */
  roles?: string[];
  /**
   * Extra access-token claims. Must be JSON values (string, finite number, boolean, null,
   * arrays, plain objects; depth up to 32; at most 4 KiB as UTF-8 JSON once reserved names are
   * dropped), otherwise `issueSession` throws `Error('invalid claims')`.
   * These names are reserved and dropped: `iss`, `aud`, `sub`, `exp`, `iat`, `nbf`, `jti`, `amr`,
   * `auth_time`, `scope`, `roles`, `token_use`, `sid`, `client_id`, `cnf`.
   */
  claims?: Record<string, unknown>;
}

const SESSION_OPTIONS: Record<keyof IssueSessionOptions, true> = {
  amr: true,
  authTimeSec: true,
  scope: true,
  roles: true,
  claims: true,
};

/** Tokens returned by `issueSession` / `refreshSession`. Lifetimes are in seconds. */
export interface Session {
  /** Signed access token (JWT, `typ: at+jwt`). */
  accessToken: string;
  /** Opaque, single-use: each `refreshSession` consumes it and returns a successor. */
  refreshToken: string;
  /** Always `'Bearer'`. */
  tokenType: 'Bearer';
  /** Access token lifetime, seconds. */
  expiresIn: number;
  /** Refresh token lifetime, seconds (capped by `sessionMaxAge`). */
  refreshExpiresIn: number;
}

/**
 * Claims set by the service; caller values are dropped. `token_use` is reserved so a caller
 * cannot mark our tokens the way generic-mode clients deny them; `sid`, `client_id` and `cnf`
 * (session, OAuth client, key binding) so a later version can set them without a major release.
 * Keep in sync with the `IssueSessionOptions.claims` TSDoc.
 */
export const RESERVED_CLAIMS: readonly string[] = Object.freeze([
  'iss',
  'aud',
  'sub',
  'exp',
  'iat',
  'nbf',
  'jti',
  'amr',
  'auth_time',
  'scope',
  'roles',
  'token_use',
  'sid',
  'client_id',
  'cnf',
]);

/** 32 bytes in base64url (no padding). */
export const REFRESH_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const REFRESH_TOKEN_LENGTH = 43;
/** Nesting limit for caller claims (the claims object itself is level 1); also stops cycles. */
const MAX_CLAIMS_DEPTH = 32;
/**
 * Serialized (UTF-8 JSON) size cap for custom claims. base64url grows it ~4/3, so with the other
 * claims and the signature the token stays under an 8 KB header limit (nginx default).
 */
const MAX_CLAIMS_BYTES = 4096;

const isNonEmptyString = (value: unknown): value is string =>
  typeof value === 'string' && value !== '';

const isNonEmptyStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length > 0 && value.every(isNonEmptyString);

/** Throws `Error('invalid session subject')` unless `subject` is a non-empty string. */
export function assertSubject(subject: unknown): asserts subject is string {
  if (!isNonEmptyString(subject)) throw new Error('invalid session subject');
}

/**
 * Validates `issueSession` input and copies it into the session data a refresh family carries.
 * Invalid input is a programmer error: a plain `Error`, never a 401.
 */
export function toSessionData(
  subject: string,
  opts: IssueSessionOptions,
  nowMs: number,
): SessionData {
  assertSubject(subject);
  const unknown = findUnknownOption(opts ?? {}, SESSION_OPTIONS);
  if (unknown !== undefined) throw new Error(`unknown session option${quoteOption(unknown)}`);
  const { amr, authTimeSec, scope, roles, claims } = (opts ?? {}) as Partial<IssueSessionOptions>;
  if (!isNonEmptyStringArray(amr)) throw new Error('invalid amr');
  if (authTimeSec !== undefined && !(Number.isSafeInteger(authTimeSec) && authTimeSec >= 0)) {
    throw new Error('invalid authTimeSec');
  }
  const normalizedScope = scope === undefined ? undefined : normalizeScope(scope);
  if (roles !== undefined && !(Array.isArray(roles) && roles.every(isNonEmptyString))) {
    throw new Error('invalid roles');
  }
  const data: SessionData = {
    subject,
    amr: [...amr],
    authTimeSec: authTimeSec ?? Math.floor(nowMs / 1000),
    claims: copyClaims(claims),
  };
  if (normalizedScope !== undefined) data.scope = normalizedScope;
  if (roles !== undefined) data.roles = [...roles];
  return data;
}

function normalizeScope(scope: unknown): string {
  if (isNonEmptyString(scope)) return scope;
  if (isNonEmptyStringArray(scope) && scope.every(s => !/\s/.test(s))) return scope.join(' ');
  throw new Error('invalid scope');
}

/**
 * Caller input: claims must be a plain (or null-prototype) object holding only JSON values,
 * so what is signed is what a store can round-trip.
 */
function copyClaims(claims: unknown): Record<string, unknown> {
  if (claims === undefined) return {};
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
    throw new Error('invalid claims');
  }
  assertJsonValue(claims, 1);
  const kept = filterClaims(claims);
  // Measured after reserved names are dropped: only what is signed counts.
  if (Buffer.byteLength(JSON.stringify(kept), 'utf8') > MAX_CLAIMS_BYTES) {
    throw new Error('invalid claims');
  }
  return kept;
}

/**
 * Accepts a string, a finite number, a boolean, `null`, an array or a plain (or
 * null-prototype) object, recursively, up to `MAX_CLAIMS_DEPTH` levels of nesting.
 * Anything else (BigInt, function, symbol, `undefined`, NaN, Infinity, Date, class
 * instance, array hole) throws `Error('invalid claims')`.
 */
function assertJsonValue(value: unknown, depth: number): void {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (Number.isFinite(value)) return;
    throw new Error('invalid claims');
  }
  if (typeof value !== 'object' || depth > MAX_CLAIMS_DEPTH) throw new Error('invalid claims');
  if (Array.isArray(value)) {
    // Index loop, not for-of over keys: holes read as undefined and are rejected.
    for (let i = 0; i < value.length; i++) assertJsonValue(value[i], depth + 1);
    return;
  }
  if (!isPlainPrototype(value)) throw new Error('invalid claims');
  for (const name of Object.keys(value)) {
    assertJsonValue((value as Record<string, unknown>)[name], depth + 1);
  }
}

/**
 * Own enumerable keys into a fresh object, minus reserved names and `__proto__`. Accepts any
 * non-null object: a store may hydrate claims into a class instance.
 */
function filterClaims(claims: unknown): Record<string, unknown> {
  if (claims === undefined) return {};
  if (typeof claims !== 'object' || claims === null) throw new Error('invalid claims');
  const copy: Record<string, unknown> = {};
  for (const name of Object.keys(claims)) {
    if (name === '__proto__' || RESERVED_CLAIMS.includes(name)) continue;
    copy[name] = (claims as Record<string, unknown>)[name];
  }
  return copy;
}

function isPlainPrototype(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Access-token claims for a session: caller claims first, then the session's own. */
export function accessTokenClaims(session: SessionData): Record<string, unknown> {
  // Re-filtered: the session may come back from an external store (and after consume, so
  // do not reject a non-plain object here: that would burn the token).
  const claims: Record<string, unknown> = {
    ...filterClaims(session.claims),
    sub: session.subject,
    amr: session.amr,
    auth_time: session.authTimeSec,
  };
  if (session.scope !== undefined) claims.scope = session.scope;
  if (session.roles !== undefined) claims.roles = session.roles;
  return claims;
}

/** A new opaque refresh token: 32 random bytes, base64url. */
export function newRefreshToken(): string {
  return randomBytes(32).toString('base64url');
}

/** True for a string shaped like a refresh token. Checks the length before the pattern. */
export function isRefreshTokenShape(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length === REFRESH_TOKEN_LENGTH &&
    REFRESH_TOKEN_PATTERN.test(value)
  );
}

/** SHA-256 hex of a refresh token: the only form a store ever sees. */
export function hashRefreshToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}
