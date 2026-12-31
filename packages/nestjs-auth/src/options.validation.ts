import { SIGNING_ALGORITHMS } from '@mik3dev/auth-crypto';
import type {
  AuthClientModuleAsyncOptions,
  AuthClientModuleOptions,
  AuthModuleAsyncOptions,
  AuthModuleOptions,
} from './interfaces';
import { toSeconds } from './sessions/duration';
import { findUnknownOption, quoteOption } from './unknown-options';

/** Upper bound for `clockToleranceSec`: more skew than this hides a broken clock. */
export const MAX_CLOCK_TOLERANCE_SEC = 300;

type Fields = Record<string, unknown>;
type Fail = (message: string) => never;

class InvalidOptionsError extends Error {
  constructor(module: string, message: string) {
    super(`[${module}] Invalid options: ${message}`);
    this.name = 'InvalidOptionsError';
  }
}

const failIssuer: Fail = message => {
  throw new InvalidOptionsError('AuthenticationModule', message);
};
const failClient: Fail = message => {
  throw new InvalidOptionsError('AuthenticationClientModule', message);
};

// Every option of each call. The types make a missing or extra name a compile error.
const ISSUER_OPTIONS: Record<keyof AuthModuleOptions, true> = {
  keys: true,
  keyStore: true,
  issuer: true,
  audience: true,
  accessTokenExpiresIn: true,
  refreshTokenExpiresIn: true,
  sessionMaxAge: true,
  refreshTokenStore: true,
  revocationStore: true,
  onAuthEvent: true,
  jwksRoute: true,
  clockToleranceSec: true,
  globalGuard: true,
  extractors: true,
  validateUser: true,
};
const CLIENT_OPTIONS: Record<keyof AuthClientModuleOptions, true> = {
  keys: true,
  jwksUrl: true,
  allowInsecureJwksUrl: true,
  algorithms: true,
  allowGenericTyp: true,
  issuer: true,
  audience: true,
  clockToleranceSec: true,
  globalGuard: true,
  extractors: true,
  validateUser: true,
  revocationStore: true,
};
const CLIENT_ASYNC_OPTIONS: Record<keyof AuthClientModuleAsyncOptions, true> = {
  imports: true,
  inject: true,
  useFactory: true,
};
const ISSUER_ASYNC_OPTIONS: Record<keyof AuthModuleAsyncOptions, true> = {
  ...CLIENT_ASYNC_OPTIONS,
  jwksRoute: true,
};

/**
 * Rejects an own option outside `known`, which would silently do nothing. When it is one of
 * `misplaced`, the message says where it belongs.
 */
function rejectUnknown(o: Fields, known: object, misplaced: object, where: string, fail: Fail) {
  const name = findUnknownOption(o, known);
  if (name === undefined) return;
  if (Object.hasOwn(misplaced, name)) fail(`${String(name)} ${where}`);
  fail(`unknown option${quoteOption(name)}`);
}

const FROM_FACTORY = 'must be returned by useFactory, not set next to it';

/**
 * Validates the static fields of the issuer's `registerAsync` options. Nest registers controllers
 * before the factory runs, so `jwksRoute` cannot come from its result.
 */
export function assertAuthModuleAsyncOptions(options: unknown): void {
  const o = asObject(options, failIssuer);
  rejectUnknown(o, ISSUER_ASYNC_OPTIONS, ISSUER_OPTIONS, FROM_FACTORY, failIssuer);
  optionalBoolean(o, 'jwksRoute', failIssuer);
}

/** Validates the static fields of the resource server's `registerAsync` options. */
export function assertAuthClientModuleAsyncOptions(options: unknown): void {
  const o = asObject(options, failClient);
  rejectUnknown(o, CLIENT_ASYNC_OPTIONS, CLIENT_OPTIONS, FROM_FACTORY, failClient);
}

/** Validates what the issuer's `useFactory` returned: `jwksRoute` there would silently do nothing. */
export function assertAuthModuleFactoryResult(
  options: unknown,
): asserts options is AuthModuleOptions {
  assertAuthModuleOptions(options);
  // Own (even undefined) or inherited, such as a getter of a config class.
  if (Object.hasOwn(options, 'jwksRoute') || options.jwksRoute !== undefined) {
    failIssuer('jwksRoute must be set next to useFactory, not returned by it');
  }
}

/**
 * Validates the shape of issuer options. Throws with the name of the offending option and
 * never echoes values. Key contents are imported, and rejected, at boot by auth-crypto.
 */
export function assertAuthModuleOptions(options: unknown): asserts options is AuthModuleOptions {
  const fail = failIssuer;
  const o = asObject(options, fail);

  rejectUnknown(o, ISSUER_OPTIONS, CLIENT_OPTIONS, 'is an AuthenticationClientModule option', fail);
  requireNonEmptyString(o, 'issuer', fail);
  requireNonEmptyString(o, 'audience', fail);
  requireGuardOptions(o, fail);
  requireExpiresIn(o, 'accessTokenExpiresIn', fail);
  requireExpiresIn(o, 'refreshTokenExpiresIn', fail);
  if (o.sessionMaxAge !== undefined) requireExpiresIn(o, 'sessionMaxAge', fail);
  if (o.refreshTokenStore !== undefined) requireRefreshTokenStore(o.refreshTokenStore, fail);
  optionalClockTolerance(o, fail);
  if (o.revocationStore !== undefined) requireRevocationStore(o.revocationStore, fail);
  optionalBoolean(o, 'jwksRoute', fail);
  if (o.onAuthEvent !== undefined && typeof o.onAuthEvent !== 'function') {
    fail('onAuthEvent must be a function');
  }

  if ((o.keys === undefined) === (o.keyStore === undefined)) {
    fail('exactly one of keys or keyStore must be provided');
  }
  if (o.keys !== undefined) requireKeyList(o.keys, fail);
  if (o.keyStore !== undefined) requireKeyStore(o.keyStore, fail);
}

/** Validates the shape of resource-server (client) options. */
export function assertAuthClientModuleOptions(
  options: unknown,
): asserts options is AuthClientModuleOptions {
  const fail = failClient;
  const o = asObject(options, fail);

  // Removed option: fail loudly instead of ignoring it, whatever its value.
  if (Object.hasOwn(o, 'allowMissingTokenUse')) {
    fail('allowMissingTokenUse was removed; use allowGenericTyp');
  }
  rejectUnknown(o, CLIENT_OPTIONS, ISSUER_OPTIONS, 'is an AuthenticationModule option', fail);
  requireNonEmptyString(o, 'issuer', fail);
  requireNonEmptyString(o, 'audience', fail);
  requireGuardOptions(o, fail);
  optionalClockTolerance(o, fail);
  if (o.revocationStore !== undefined) requireRevocationStore(o.revocationStore, fail);
  // A string such as "false" is truthy: reject it instead of enabling the weaker rule.
  optionalBoolean(o, 'allowGenericTyp', fail);
  optionalBoolean(o, 'allowInsecureJwksUrl', fail);
  if (o.algorithms !== undefined) requireAlgorithms(o.algorithms, fail);

  if ((o.keys === undefined) === (o.jwksUrl === undefined)) {
    fail('exactly one of keys or jwksUrl must be provided');
  }
  if (o.keys !== undefined) {
    requireKeyList(o.keys, fail);
    // A resource server only verifies; holding the signing key would let it mint tokens.
    if ((o.keys as Fields[]).some(k => k.privateKey !== undefined)) {
      fail('keys must be public keys only (privateKey is not allowed on a resource server)');
    }
  }
  if (o.jwksUrl !== undefined) requireJwksUrl(o, fail);
}

function asObject(options: unknown, fail: Fail): Fields {
  if (typeof options !== 'object' || options === null) fail('options must be an object');
  return options as Fields;
}

function requireNonEmptyString(o: Fields, field: string, fail: Fail): void {
  const value = o[field];
  if (typeof value !== 'string' || value.trim() === '') {
    fail(`${field} must be a non-empty string`);
  }
}

function requireExpiresIn(o: Fields, field: string, fail: Fail): void {
  const value = o[field];
  let valid = false;
  if (typeof value === 'string' || typeof value === 'number') {
    try {
      valid = toSeconds(value) >= 1;
    } catch {
      valid = false;
    }
  }
  if (!valid) {
    fail(`${field} must be a positive whole number of seconds or a timespan string like "15m"`);
  }
}

function optionalBoolean(o: Fields, field: string, fail: Fail): void {
  const value = o[field];
  if (value !== undefined && typeof value !== 'boolean') fail(`${field} must be a boolean`);
}

/** Options shared by both modules: global guard switch, token extractors, user validation. */
function requireGuardOptions(o: Fields, fail: Fail): void {
  optionalBoolean(o, 'globalGuard', fail);
  if (
    o.extractors !== undefined &&
    (!Array.isArray(o.extractors) ||
      o.extractors.length === 0 ||
      !Array.from(o.extractors as unknown[]).every(e => typeof e === 'function'))
  ) {
    fail('extractors must be a non-empty array of functions');
  }
  if (o.validateUser !== undefined && typeof o.validateUser !== 'function') {
    fail('validateUser must be a function');
  }
}

function optionalClockTolerance(o: Fields, fail: Fail): void {
  const value = o.clockToleranceSec;
  if (value === undefined) return;
  if (
    typeof value !== 'number' ||
    !Number.isFinite(value) ||
    value < 0 ||
    value > MAX_CLOCK_TOLERANCE_SEC
  ) {
    fail(`clockToleranceSec must be a finite number between 0 and ${MAX_CLOCK_TOLERANCE_SEC}`);
  }
}

function requireKeyList(keys: unknown, fail: Fail): void {
  if (
    !Array.isArray(keys) ||
    keys.length === 0 ||
    !Array.from(keys).every(k => typeof k === 'object' && k !== null) // from: every() skips holes
  ) {
    fail('keys must be a non-empty array of key objects');
  }
}

function requireKeyStore(store: unknown, fail: Fail): void {
  const s = store as Fields | null;
  if (
    typeof s !== 'object' ||
    s === null ||
    typeof s.getActiveSigningKey !== 'function' ||
    typeof s.getVerificationKeys !== 'function'
  ) {
    fail('keyStore must expose getActiveSigningKey() and getVerificationKeys()');
  }
}

function requireRefreshTokenStore(store: unknown, fail: Fail): void {
  const s = store as Fields | null;
  if (
    typeof s !== 'object' ||
    s === null ||
    !['save', 'find', 'consume', 'revokeFamily', 'revokeSubject'].every(
      m => typeof s[m] === 'function',
    )
  ) {
    fail(
      'refreshTokenStore must expose save(), find(), consume(), revokeFamily() and revokeSubject()',
    );
  }
}

function requireRevocationStore(store: unknown, fail: Fail): void {
  const s = store as Fields | null;
  if (
    typeof s !== 'object' ||
    s === null ||
    typeof s.revoke !== 'function' ||
    typeof s.isRevoked !== 'function'
  ) {
    fail('revocationStore must expose revoke() and isRevoked()');
  }
}

function requireAlgorithms(algorithms: unknown, fail: Fail): void {
  const allowed: readonly unknown[] = SIGNING_ALGORITHMS;
  if (
    !Array.isArray(algorithms) ||
    algorithms.length === 0 ||
    !Array.from(algorithms).every(a => allowed.includes(a)) // from: every() skips holes
  ) {
    fail(`algorithms must be a non-empty subset of ${SIGNING_ALGORITHMS.join(', ')}`);
  }
}

function requireJwksUrl(o: Fields, fail: Fail): void {
  if (typeof o.jwksUrl !== 'string' || !URL.canParse(o.jwksUrl)) {
    fail('jwksUrl must be a valid URL');
  }
  const { protocol } = new URL(o.jwksUrl as string);
  // allowInsecureJwksUrl unlocks plain http only; file:, data: and the rest stay refused.
  if (protocol !== 'https:' && !(protocol === 'http:' && o.allowInsecureJwksUrl === true)) {
    fail('jwksUrl must use https (set allowInsecureJwksUrl: true only for local http development)');
  }
}
