import { createHash, randomBytes } from 'node:crypto';
import { findUnknownOption, isOptionsObject, quoteOption } from '../unknown-options';
import type { ConsumeResult, SessionData } from './refresh-token-store';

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
   * The client (app) the session is for: claim `client_id`. The refresh token is bound to it:
   * `refreshSession` needs the same `clientId`.
   */
  clientId?: string;
  /**
   * The API the access token is for: claim `aud`. Default: the module's `audience`, which is the only
   * one the issuer's own guard accepts. When it comes from a request, check it against your own list
   * first.
   */
  audience?: string;
  /**
   * The login that several sessions share (single sign-on): claim `sid`. It is not
   * `Session.sessionId`, which is one app's chain of refresh tokens.
   */
  loginId?: string;
  /**
   * Extra access-token claims. Must be JSON values (string, finite number, boolean, null,
   * arrays, plain objects; depth up to 32; at most 4 KiB as UTF-8 JSON), otherwise it throws
   * `Error('invalid claims')`.
   * These names are reserved and throw `claim "<name>" is reserved`: `iss`, `aud`, `sub`, `exp`,
   * `iat`, `nbf`, `jti`, `amr`, `auth_time`, `scope`, `roles`, `token_use`, `sid`, `client_id`, `cnf`.
   */
  claims?: Record<string, unknown>;
}

/** Options of `issueAccessToken`: those of `issueSession`, all of them optional. */
export interface IssueAccessTokenOptions extends Omit<IssueSessionOptions, 'amr'> {
  /**
   * Authentication methods (RFC 8176). Leave it out when nobody logged in (`client_credentials`): the
   * token then has no `amr`, and has `auth_time` only when `authTimeSec` is given.
   */
  amr?: string[];
}

const SESSION_OPTIONS: Record<keyof IssueSessionOptions, true> = {
  amr: true,
  authTimeSec: true,
  scope: true,
  roles: true,
  clientId: true,
  audience: true,
  loginId: true,
  claims: true,
};

/** Who presents a refresh token to `refreshSession` or `revokeSession`. */
export interface ClientCheckOptions {
  /**
   * The client that presents the token: the one your app authenticated, or the `client_id` of the
   * request of a public client. It may come straight from the request: anything that is not the exact
   * string given to `issueSession` is a mismatch. `undefined` matches only a session without a client.
   */
  clientId: unknown;
}

const CLIENT_OPTIONS: Record<keyof ClientCheckOptions, true> = { clientId: true };

/** What `issueAccessToken` returns. */
export interface IssuedAccessToken {
  /** Signed access token (JWT, `typ: at+jwt`). */
  accessToken: string;
  /** Always `'Bearer'`. */
  tokenType: 'Bearer';
  /** Access token lifetime, seconds. */
  expiresIn: number;
  /** The `jti` of the access token. With `exp`, what `revokeAccessToken` needs. */
  jti: string;
  /** The `exp` of the access token, epoch seconds. */
  exp: number;
  /** The scope of the access token, space-delimited, when it has one. */
  scope?: string;
}

/** Tokens returned by `issueSession` / `refreshSession`. Lifetimes are in seconds. */
export interface Session extends IssuedAccessToken {
  /**
   * Id of the session, the same across refreshes: `sessionId` in `AuthEvent`, `familyId` in the
   * store. It grants nothing.
   */
  sessionId: string;
  /** Opaque, single-use: each `refreshSession` consumes it and returns a successor. */
  refreshToken: string;
  /** Refresh token lifetime, seconds (capped by `sessionMaxAge`). */
  refreshExpiresIn: number;
}

/**
 * Claims only the service sets, with the option that sets each one, if any. `token_use` is reserved so
 * a caller cannot mark our tokens the way generic-mode clients deny them; `cnf` (key binding) so a
 * later version can set it without a major release.
 * Keep in sync with the `IssueSessionOptions.claims` TSDoc.
 */
export const RESERVED_CLAIMS: ReadonlyMap<string, keyof IssueSessionOptions | undefined> = new Map([
  ['iss', undefined],
  ['aud', 'audience'],
  ['sub', undefined],
  ['exp', undefined],
  ['iat', undefined],
  ['nbf', undefined],
  ['jti', undefined],
  ['amr', 'amr'],
  ['auth_time', 'authTimeSec'],
  ['scope', 'scope'],
  ['roles', 'roles'],
  ['token_use', undefined],
  ['sid', 'loginId'],
  ['client_id', 'clientId'],
  ['cnf', undefined],
]);

/** What an access token says. A session always has `amr` and `authTimeSec`; a lone token may not. */
export type AccessTokenData = Omit<SessionData, 'amr' | 'authTimeSec'> &
  Partial<Pick<SessionData, 'amr' | 'authTimeSec'>>;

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

/** `Array.from`, since `every` skips holes. */
const isStringList = (value: unknown[]): value is string[] =>
  Array.from(value).every(isNonEmptyString);

const isNonEmptyStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length > 0 && isStringList(value);

/** Throws `Error('invalid session subject')` unless `subject` is a non-empty string. */
export function assertSubject(subject: unknown): asserts subject is string {
  if (!isNonEmptyString(subject)) throw new Error('invalid session subject');
}

/** `toAccessTokenData` for a login, which always has its authentication methods. */
export function toSessionData(
  subject: string,
  opts: IssueSessionOptions,
  nowMs: number,
): SessionData {
  const data = toAccessTokenData(subject, opts, nowMs);
  const { amr, authTimeSec } = data;
  if (amr === undefined || authTimeSec === undefined) throw new Error('invalid amr');
  return { ...data, amr, authTimeSec };
}

/**
 * Validates the input of `issueSession` / `issueAccessToken` and copies it.
 * Invalid input is a programmer error: a plain `Error`, never a 401.
 */
export function toAccessTokenData(
  subject: string,
  opts: IssueAccessTokenOptions,
  nowMs: number,
): AccessTokenData {
  assertSubject(subject);
  if (opts !== undefined && !isOptionsObject(opts)) {
    throw new Error('session options must be an object');
  }
  const unknown = findUnknownOption(opts ?? {}, SESSION_OPTIONS);
  if (unknown !== undefined) throw new Error(`unknown session option${quoteOption(unknown)}`);
  const { amr, authTimeSec, scope, roles, claims } = opts ?? {};
  if (amr !== undefined && !isNonEmptyStringArray(amr)) throw new Error('invalid amr');
  if (authTimeSec !== undefined && !(Number.isSafeInteger(authTimeSec) && authTimeSec >= 0)) {
    throw new Error('invalid authTimeSec');
  }
  const normalizedScope = scope === undefined ? undefined : normalizeScope(scope);
  if (roles !== undefined && !(Array.isArray(roles) && isStringList(roles))) {
    throw new Error('invalid roles');
  }
  const data: AccessTokenData = {
    subject,
    clientId: optionalId(opts, 'clientId'),
    audience: optionalId(opts, 'audience'),
    loginId: optionalId(opts, 'loginId'),
    claims: copyClaims(claims),
  };
  if (amr !== undefined) data.amr = [...amr];
  if (authTimeSec !== undefined) data.authTimeSec = authTimeSec;
  else if (amr !== undefined) data.authTimeSec = Math.floor(nowMs / 1000);
  if (normalizedScope !== undefined) data.scope = normalizedScope;
  if (roles !== undefined) data.roles = [...roles];
  return data;
}

function optionalId(
  opts: IssueAccessTokenOptions | undefined,
  name: 'clientId' | 'audience' | 'loginId',
): string | undefined {
  const value: unknown = opts?.[name];
  if (value !== undefined && !isNonEmptyString(value)) throw new Error(`invalid ${name}`);
  return value;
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
  for (const name of Object.keys(claims)) {
    if (!RESERVED_CLAIMS.has(name)) continue;
    const option = RESERVED_CLAIMS.get(name);
    const hint = option === undefined ? '' : `: use the ${option} option`;
    throw new Error(`claim "${name}" is reserved${hint}`);
  }
  const kept = filterClaims(claims);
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
 * object: a store may hydrate claims into a class instance, or give `null` for none.
 */
function filterClaims(claims: unknown): Record<string, unknown> {
  if (claims === undefined || claims === null) return {};
  if (typeof claims !== 'object') throw new Error('invalid claims');
  const copy: Record<string, unknown> = {};
  for (const name of Object.keys(claims)) {
    if (name === '__proto__' || RESERVED_CLAIMS.has(name)) continue;
    copy[name] = (claims as Record<string, unknown>)[name];
  }
  return copy;
}

function isPlainPrototype(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Access-token claims: the caller's first, then the library's own. `undefined` ones do not reach the
 * token; a store may give `null` for what was not given.
 */
export function accessTokenClaims(session: AccessTokenData): Record<string, unknown> {
  // Re-filtered: the session may come back from an external store (and after consume, so
  // do not reject a non-plain object here: that would burn the token).
  return {
    ...filterClaims(session.claims),
    sub: session.subject,
    amr: session.amr,
    auth_time: session.authTimeSec,
    client_id: session.clientId ?? undefined,
    sid: session.loginId ?? undefined,
    scope: session.scope ?? undefined,
    roles: session.roles ?? undefined,
  };
}

/** The client named by the caller. A mistyped option is a programmer error, not a mismatch. */
export function presentedClient(options: ClientCheckOptions | undefined): unknown {
  if (options !== undefined && !isOptionsObject(options)) {
    throw new Error('client options must be an object');
  }
  const unknown = findUnknownOption(options ?? {}, CLIENT_OPTIONS);
  if (unknown !== undefined) throw new Error(`unknown client option${quoteOption(unknown)}`);
  return options?.clientId;
}

/**
 * Whether a token belongs to someone other than the client that presents it.
 *
 * For a live token, any doubt is a mismatch: nothing is lost, its owner can still use it. For a used one
 * the doubt goes the other way, because this is how theft is detected: it is a mismatch only when the
 * store names another client, and a replay in any other case.
 */
export function isClientMismatch(result: ConsumeResult, presented: unknown): boolean {
  if (result.status === 'reused') {
    return isNonEmptyString(result.clientId) && result.clientId !== presented;
  }
  if (result.status !== 'ok') return false;
  // `session?.`: a custom store may return a record without it, which logout never needed.
  const stored: unknown = result.record.session?.clientId ?? undefined;
  return stored !== presented || (presented !== undefined && !isNonEmptyString(presented));
}

/**
 * Throws when a store gives back a session that no token can be signed from. Checked on the answer of
 * `find`: after `consume` the error would use the token up, and a retry would look like a replay.
 */
export function assertStoredSession(session: SessionData | undefined): void {
  const audience: unknown = session?.audience ?? undefined;
  if (!isNonEmptyString(session?.subject) || (audience !== undefined && !isNonEmptyString(audience))) {
    throw new Error('the refresh token store returned an invalid session');
  }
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
