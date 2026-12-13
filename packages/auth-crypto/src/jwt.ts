import type { KeyObject } from 'node:crypto';
import { jwtVerify, SignJWT } from 'jose';
import { isSigningAlgorithm, type SigningAlgorithm } from './algorithms';
import { KeyError, TokenError } from './errors';
import type { KeyStore } from './key-store';
import type { ManagedKey } from './keys';

export type ExpiresIn = number | string; // seconds, or jose timespan ("15m", "7d")

export interface SignOptions {
  issuer: string;
  audience: string;
  expiresIn: ExpiresIn;
  /** JOSE header `typ`; defaults to 'JWT'. */
  typ?: string;
  /** Sets the `jti` claim. */
  jwtId?: string;
  /**
   * `iat` in epoch seconds (a non-negative integer); `exp` becomes `issuedAt + expiresIn`.
   * Omitted, both follow the wall clock at signing time.
   */
  issuedAt?: number;
}

export interface TypRule {
  values: readonly string[];
  /** Accept a token without a `typ` header. Default false. */
  allowMissing?: boolean;
}

export interface JwsHeaderLike {
  alg?: string;
  kid?: string;
}

export type KeyResolver = (header: JwsHeaderLike) => Promise<KeyObject>;

export interface VerifyOptions {
  issuer: string;
  audience: string;
  algorithms: readonly SigningAlgorithm[];
  clockToleranceSec?: number;
  /** Undefined means no typ check. */
  typ?: TypRule;
}

const UNIT_SECONDS: Readonly<Record<string, number>> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86_400,
  w: 604_800,
  y: 31_557_600,
};
// jose's timespan grammar (jose 6 lib/jwt_claims_set.js), so a string means what it means to jose.
const TIMESPAN =
  /^(\+|-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)(?: (ago|from now))?$/i;

/** Seconds for a timespan string, resolved exactly as jose resolves a relative timespan. */
function timespanSeconds(value: string): number {
  const matched = TIMESPAN.exec(value);
  if (!matched || (matched[4] && matched[1])) throw new TypeError('Invalid time period format');
  const seconds = Math.round(
    Number.parseFloat(matched[2]) * UNIT_SECONDS[matched[3][0].toLowerCase()],
  );
  if (!Number.isFinite(seconds)) throw new TypeError('Invalid time period format');
  return matched[1] === '-' || matched[4]?.toLowerCase() === 'ago' ? -seconds : seconds;
}

export async function signJwt(
  key: ManagedKey,
  claims: Record<string, unknown>,
  options: SignOptions,
): Promise<string> {
  if (!key.privateKey) throw new KeyError('key has no private key and cannot sign');
  const { issuedAt } = options;
  if (issuedAt !== undefined && !(Number.isInteger(issuedAt) && issuedAt >= 0)) {
    throw new Error('issuedAt must be a non-negative integer');
  }
  // jose reads a bare number as an absolute epoch time, so seconds-from-now becomes a timespan.
  const expiresIn =
    typeof options.expiresIn === 'number' ? `${options.expiresIn}s` : options.expiresIn;
  // Caller claims go first; the registered claims set below always win.
  const jwt = new SignJWT({ ...claims })
    .setProtectedHeader({ alg: key.alg, kid: key.kid, typ: options.typ ?? 'JWT' })
    .setIssuer(options.issuer)
    .setAudience(options.audience);
  if (issuedAt === undefined) jwt.setIssuedAt().setExpirationTime(expiresIn);
  else jwt.setIssuedAt(issuedAt).setExpirationTime(issuedAt + timespanSeconds(expiresIn));
  if (options.jwtId !== undefined) jwt.setJti(options.jwtId);
  return jwt.sign(key.privateKey);
}

/** Binds the header alg to the resolved key's alg, so a key can never be used with another alg. */
function bind(key: ManagedKey | undefined, header: JwsHeaderLike): KeyObject {
  if (!key || header.alg !== key.alg) throw new TokenError();
  return key.publicKey;
}

function pick(keys: readonly ManagedKey[], header: JwsHeaderLike): KeyObject {
  if (header.kid !== undefined) {
    return bind(
      keys.find(k => k.kid === header.kid),
      header,
    );
  }
  // Without a kid only an unambiguous single key may be used.
  return bind(keys.length === 1 ? keys[0] : undefined, header);
}

export function localKeyResolver(keys: readonly ManagedKey[]): KeyResolver {
  const snapshot = [...keys];
  return async header => pick(snapshot, header);
}

/** Re-reads the store on every call, so rotated-in keys are seen without rebuilding. */
export function keyStoreResolver(store: KeyStore): KeyResolver {
  return async header => pick(await store.getVerificationKeys(), header);
}

const CAUSE_FIELDS = ['name', 'code', 'claim', 'reason'] as const;

/**
 * jose errors retain the full claims set (`payload`), so the raw error must never travel.
 * Copy only short string diagnostics; no payload, no nested cause.
 */
function sanitizeCause(error: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof error !== 'object' || error === null) return out;
  const source = error as Record<string, unknown>;
  for (const field of CAUSE_FIELDS) {
    const value = source[field];
    if (typeof value === 'string') out[field] = value;
  }
  return out;
}

/** Lowercases and strips one leading `application/` (RFC 7515 4.1.9). */
function normalizeTyp(value: string): string {
  const lower = value.toLowerCase();
  return lower.startsWith('application/') ? lower.slice('application/'.length) : lower;
}

/** Only an absent `typ` counts as missing; a present non-string `typ` is a mismatch. */
function assertTyp(header: { typ?: unknown }, rule: TypRule): void {
  const { typ } = header;
  let ok: boolean;
  if (typ === undefined) ok = rule.allowMissing === true;
  else if (typeof typ !== 'string') ok = false;
  else {
    const actual = normalizeTyp(typ);
    ok = rule.values.some(v => normalizeTyp(v) === actual);
  }
  if (!ok) throw new TokenError({ cause: { name: 'TypMismatch' } });
}

export async function verifyJwt(
  token: string,
  resolver: KeyResolver,
  options: VerifyOptions,
): Promise<Record<string, unknown>> {
  try {
    const { payload, protectedHeader } = await jwtVerify(
      token,
      async header => {
        if (!isSigningAlgorithm(header.alg)) throw new TokenError();
        try {
          return await resolver({ alg: header.alg, kid: header.kid });
        } catch (error) {
          if (error instanceof TokenError) throw error;
          // A store or network failure: say so by name, never by message.
          throw new TokenError({ cause: { name: 'KeyResolutionError' } });
        }
      },
      {
        issuer: options.issuer,
        audience: options.audience,
        algorithms: [...options.algorithms],
        requiredClaims: ['sub', 'exp'],
        clockTolerance: options.clockToleranceSec ?? 0,
      },
    );
    if (options.typ) assertTyp(protectedHeader, options.typ);
    return payload as Record<string, unknown>;
  } catch (cause) {
    // A TokenError from the resolver already carries a sanitized cause; keep it readable.
    const source = cause instanceof TokenError && cause.cause !== undefined ? cause.cause : cause;
    throw new TokenError({ cause: sanitizeCause(source) });
  }
}
