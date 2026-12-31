import type { KeyObject } from 'node:crypto';
import { errors, jwtVerify, SignJWT } from 'jose';
import { isSigningAlgorithm, type SigningAlgorithm } from './algorithms';
import { KeyError, KeysUnavailableError, TokenError } from './errors';
import type { KeyStore } from './key-store';
import type { ManagedKey } from './keys';
import { assertKnownOptions } from './known-options';

/** Token lifetime: seconds as a number, or a jose timespan string such as `"15m"` or `"7d"`. */
export type ExpiresIn = number | string; // seconds, or jose timespan ("15m", "7d")

/** Options for `signJwt`. */
export interface SignOptions {
  /** Sets the `iss` claim. A value that is not a non-empty string is a `KeyError`. */
  issuer: string;
  /** Sets the `aud` claim. A value that is not a non-empty string is a `KeyError`. */
  audience: string;
  /** Lifetime of the token; `exp` is set from it. Less than a second, or in the past, is a `KeyError`. */
  expiresIn: ExpiresIn;
  /** JOSE header `typ`; defaults to 'JWT'. */
  typ?: string;
  /** Sets the `jti` claim. */
  jwtId?: string;
  /**
   * `iat` in epoch seconds (a non-negative safe integer); `exp` becomes `issuedAt + expiresIn`,
   * and `expiresIn` must then be whole seconds (a positive safe integer, not a timespan string).
   * Omitted, both follow the wall clock at signing time.
   */
  issuedAt?: number;
}

/** Rule for the JOSE `typ` header of a token being verified. */
export interface TypRule {
  /**
   * Accepted `typ` values, compared case-insensitively; a leading `application/` is ignored. At least
   * one, and none of them empty.
   */
  values: readonly string[];
  /** Accept a token without a `typ` header. Default false. */
  allowMissing?: boolean;
}

/** The header fields a `KeyResolver` receives. */
export interface JwsHeaderLike {
  /** Algorithm named in the token header. */
  alg?: string;
  /** Key id named in the token header. */
  kid?: string;
}

/**
 * Finds the verification key for a token header.
 *
 * It rejects with a `TokenError` when no key matches. Any other error means that the keys could not be
 * read, and `verifyJwt` reports it as `KeysUnavailableError`.
 *
 * The built-in resolvers (`localKeyResolver`, `keyStoreResolver`, `RemoteJwks`) only return a key for the `alg`
 * it was imported for. A custom resolver must enforce that binding itself: reject a header `alg` its key was not
 * imported for, since `verifyJwt` only checks the header against `options.algorithms`.
 */
export type KeyResolver = (header: JwsHeaderLike) => Promise<KeyObject>;

/** Options for `verifyJwt`. */
export interface VerifyOptions {
  /** Required `iss` claim. A value that is not a non-empty string is a `KeyError`. */
  issuer: string;
  /**
   * Required `aud` claim. With a list, one match is enough. An empty value or list is a `KeyError`,
   * never "any audience".
   */
  audience: string | readonly string[];
  /**
   * Algorithms a token header may use; there is no default. A missing or empty list, or an unknown
   * algorithm, is a `KeyError`.
   */
  algorithms: readonly SigningAlgorithm[];
  /** Clock skew tolerated when checking `exp` and `nbf`, in seconds: a number, 0 or more. */
  clockToleranceSec?: number;
  /**
   * The `typ` header a token must have, such as `{ values: ['at+jwt'] }` for access tokens or
   * `{ values: ['JWT'] }` for ID tokens. It is what tells one kind of token from another, so leaving it
   * out is a `KeyError`; `'any'` skips the check.
   */
  typ: TypRule | 'any';
}

const SIGN_OPTIONS: Record<keyof SignOptions, true> = {
  issuer: true,
  audience: true,
  expiresIn: true,
  typ: true,
  jwtId: true,
  issuedAt: true,
};

const TYP_RULE_FIELDS: Record<keyof TypRule, true> = { values: true, allowMissing: true };

const VERIFY_OPTIONS: Record<keyof VerifyOptions, true> = {
  issuer: true,
  audience: true,
  algorithms: true,
  clockToleranceSec: true,
  typ: true,
};

const isNonEmptyString = (value: unknown): value is string =>
  typeof value === 'string' && value !== '';

/** `iat`/`exp` from `issuedAt`; all of them must be safe integers (no timespan parsing here). */
function anchoredTimes(options: SignOptions): { iat: number; exp: number } {
  const { issuedAt, expiresIn } = options;
  if (!(typeof issuedAt === 'number' && Number.isSafeInteger(issuedAt) && issuedAt >= 0)) {
    throw new KeyError('issuedAt must be a non-negative integer');
  }
  const exp = typeof expiresIn === 'number' && expiresIn > 0 ? issuedAt + expiresIn : Number.NaN;
  if (!Number.isSafeInteger(expiresIn) || !Number.isSafeInteger(exp)) {
    throw new KeyError('expiresIn must be whole seconds when issuedAt is set');
  }
  return { iat: issuedAt, exp };
}

/** Seconds in the units of a jose timespan, by first letter. */
const UNIT_SECONDS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 3_600,
  d: 86_400,
  w: 604_800,
  y: 31_557_600,
};
/** The jose timespans that go forward: the same units, but no `-` and no `ago`. Not `+` with `from now`. */
const FORWARD_TIMESPAN =
  /^(?!\+.*from now$)\+? ?(\d+(?:\.\d+)?) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)(?: from now)?$/i;

/** jose signs a token that is already expired for `0`, `'-5m'`, `'5m ago'` or `'0.4s'` (it rounds). */
function assertLifetime(expiresIn: unknown): void {
  let seconds = typeof expiresIn === 'number' ? expiresIn : 0;
  const timespan = typeof expiresIn === 'string' ? FORWARD_TIMESPAN.exec(expiresIn) : null;
  if (timespan) seconds = Number(timespan[1]) * UNIT_SECONDS[timespan[2][0].toLowerCase()];
  const rounded = Math.round(seconds);
  if (!Number.isSafeInteger(rounded) || rounded < 1) {
    throw new KeyError('expiresIn must be a positive number of seconds or timespan');
  }
}

/** TypeScript refuses these values, but they arrive from JavaScript, or as a setting that is missing. */
function assertSignInput(claims: unknown, options: SignOptions): void {
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
    throw new KeyError('claims must be an object');
  }
  // `verifyJwt` always refuses these: a database id that is a number is an easy mistake.
  const { sub, nbf } = claims as Record<string, unknown>;
  if (sub !== undefined && !isNonEmptyString(sub)) {
    throw new KeyError('sub in claims must be a non-empty string');
  }
  if (nbf !== undefined && !Number.isFinite(nbf)) {
    throw new KeyError('nbf in claims must be a number');
  }
  for (const name of ['issuer', 'audience', 'typ', 'jwtId'] as const) {
    const value: unknown = options[name];
    if (value === undefined && (name === 'typ' || name === 'jwtId')) continue;
    if (!isNonEmptyString(value)) throw new KeyError(`${name} must be a non-empty string`);
  }
}

/**
 * Signs a JWT with the key's own algorithm and sets `kid` in the header.
 *
 * `iss`, `aud`, `exp` and `iat` are set from `options` and always win over the same names in
 * `claims`; `jti` does too, but only when `options.jwtId` is set (otherwise a `jti` in `claims`
 * is kept). Throws `KeyError` when the key has no private key, when `claims` is not an object or has a
 * `sub` or `nbf` of the wrong type, when an option is unknown or invalid and when `expiresIn` would give a
 * token that is already expired.
 */
export async function signJwt(
  key: ManagedKey,
  claims: Record<string, unknown>,
  options: SignOptions,
): Promise<string> {
  assertKnownOptions(options, SIGN_OPTIONS);
  assertSignInput(claims, options);
  if (!key.privateKey) throw new KeyError('key has no private key and cannot sign');
  const anchored = options.issuedAt === undefined ? undefined : anchoredTimes(options);
  if (anchored === undefined) assertLifetime(options.expiresIn);
  // jose reads a bare number as an absolute epoch time, so seconds-from-now becomes a timespan.
  const expiresIn =
    typeof options.expiresIn === 'number' ? `${options.expiresIn}s` : options.expiresIn;
  // Caller claims go first; the registered claims set below always win.
  const jwt = new SignJWT({ ...claims })
    .setProtectedHeader({ alg: key.alg, kid: key.kid, typ: options.typ ?? 'JWT' })
    .setIssuer(options.issuer)
    .setAudience(options.audience);
  if (anchored === undefined) jwt.setIssuedAt().setExpirationTime(expiresIn);
  else jwt.setIssuedAt(anchored.iat).setExpirationTime(anchored.exp);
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

/**
 * Resolver over a fixed set of keys. Matches the header `kid`; without one only a single key is usable.
 */
export function localKeyResolver(keys: readonly ManagedKey[]): KeyResolver {
  const snapshot = [...keys];
  return async header => pick(snapshot, header);
}

/**
 * Whatever goes wrong inside the store, it says nothing about the token. An empty list is a failure
 * too: a working store has at least its active key.
 */
async function readKeys(store: KeyStore): Promise<readonly ManagedKey[]> {
  try {
    const keys = await store.getVerificationKeys();
    if (keys.length > 0) return keys;
  } catch {
    // Reported below by name, never by message.
  }
  throw new KeysUnavailableError({ cause: { name: 'KeyResolutionError' } });
}

/** Re-reads the store on every call, so rotated-in keys are seen without rebuilding. */
export function keyStoreResolver(store: KeyStore): KeyResolver {
  return async header => pick(await readKeys(store), header);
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

/** One of two fixed names and nothing else: a resolver's own error may describe its key source. */
function keysUnavailable(error: unknown): KeysUnavailableError {
  const cause = error instanceof KeysUnavailableError ? sanitizeCause(error.cause) : {};
  const name = cause.name === 'JwksUnavailable' ? 'JwksUnavailable' : 'KeyResolutionError';
  return new KeysUnavailableError({ cause: { name } });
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

/** A copy, so that a later change of the caller's list does not change what is accepted. */
function checkedTypRule(typ: TypRule): TypRule {
  const values: unknown = typ?.values;
  const copy: unknown[] = Array.isArray(values) ? [...values] : [];
  if (copy.length === 0 || !copy.every(isNonEmptyString)) {
    throw new KeyError("typ must be a rule with a list of values, or 'any'");
  }
  assertKnownOptions(typ, TYP_RULE_FIELDS, 'typ rule field');
  const { allowMissing } = typ;
  if (allowMissing !== undefined && typeof allowMissing !== 'boolean') {
    throw new KeyError('allowMissing of the typ rule must be a boolean');
  }
  return { values: copy, allowMissing };
}

/**
 * The options that decide what is accepted, read once and checked. TypeScript refuses these values,
 * but they arrive from JavaScript or behind a cast, often as a setting that is missing, and jose
 * would then check less: it skips `iss` or `aud` when the expected value is `undefined`, and reads a
 * string tolerance as a timespan (`'1y'`).
 */
function checkedOptions(options: VerifyOptions): {
  issuer: string;
  audience: string[];
  algorithms: SigningAlgorithm[];
  typ: TypRule | 'any';
  clockTolerance: number;
} {
  const { issuer, audience, algorithms, typ } = options;
  const clockTolerance = options.clockToleranceSec ?? 0;
  if (!isNonEmptyString(issuer)) throw new KeyError('issuer must be a non-empty string');
  // Spread before the check: it turns the holes of a sparse list, which `every` skips, into undefined.
  const audiences: unknown[] = Array.isArray(audience) ? [...audience] : [audience];
  if (audiences.length === 0 || !audiences.every(isNonEmptyString)) {
    throw new KeyError('audience must be a non-empty string or a non-empty list of them');
  }
  const algs: unknown[] = Array.isArray(algorithms) ? [...algorithms] : [];
  if (algs.length === 0 || !algs.every(isSigningAlgorithm)) {
    throw new KeyError('algorithms must be a non-empty list of allowed signing algorithms');
  }
  const typRule = typ === 'any' ? typ : checkedTypRule(typ);
  if (!Number.isFinite(clockTolerance) || clockTolerance < 0) {
    throw new KeyError('clockToleranceSec must be a non-negative number of seconds');
  }
  return { issuer, audience: audiences, algorithms: algs, typ: typRule, clockTolerance };
}

/**
 * Verifies a JWT and returns its claims.
 *
 * Checks the header algorithm against `options.algorithms` (the built-in resolvers also bind it to the
 * resolved key's own algorithm; a custom `KeyResolver` must do that itself), then the signature, `iss`,
 * `aud`, time claims and `typ`. A finite `exp` and a non-empty string `sub` are always required. A token that
 * fails throws `TokenError` with a fixed message and a sanitized cause; claims never travel in errors.
 * When the keys cannot be read, the token is not checked and the error is `KeysUnavailableError`. An
 * unknown option, a missing or empty `issuer`, `audience` or `algorithms`, an algorithm outside the
 * allow-list, a missing or invalid `typ`, or an invalid `clockToleranceSec`, is a mistake in the code,
 * not in the token: `KeyError`.
 */
export async function verifyJwt(
  token: string,
  resolver: KeyResolver,
  options: VerifyOptions,
): Promise<Record<string, unknown>> {
  assertKnownOptions(options, VERIFY_OPTIONS);
  const { issuer, audience, algorithms, typ, clockTolerance } = checkedOptions(options);
  try {
    const { payload, protectedHeader } = await jwtVerify(
      token,
      async header => {
        if (!isSigningAlgorithm(header.alg)) throw new TokenError();
        // The sender chooses it, and jose does not check its type: a resolver must only see a string.
        if (header.kid !== undefined && typeof header.kid !== 'string') throw new TokenError();
        try {
          return await resolver({ alg: header.alg, kid: header.kid });
        } catch (error) {
          if (error instanceof TokenError) throw error;
          throw keysUnavailable(error);
        }
      },
      {
        issuer,
        audience,
        algorithms,
        requiredClaims: ['sub', 'exp'],
        clockTolerance,
      },
    );
    if (typ !== 'any') assertTyp(protectedHeader, typ);
    // jose takes any number, and JSON reads 1e999 as Infinity: a token that never expires. These
    // errors carry the claims; the catch drops them.
    if (!Number.isFinite(payload.exp)) {
      throw new errors.JWTClaimValidationFailed('invalid "exp" claim', payload, 'exp', 'invalid');
    }
    // requiredClaims only looks for the name.
    if (!isNonEmptyString(payload.sub)) {
      throw new errors.JWTClaimValidationFailed('invalid "sub" claim', payload, 'sub', 'invalid');
    }
    return payload as Record<string, unknown>;
  } catch (cause) {
    if (cause instanceof KeysUnavailableError) throw cause;
    // A TokenError from the resolver already carries a sanitized cause; keep it readable.
    const source = cause instanceof TokenError && cause.cause !== undefined ? cause.cause : cause;
    throw new TokenError({ cause: sanitizeCause(source) });
  }
}
