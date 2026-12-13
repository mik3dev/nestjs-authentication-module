import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import type { AuthClientModuleOptions, AuthModuleOptions } from './interfaces';

/** Minimum accepted RSA modulus length, in bits. */
export const MIN_RSA_MODULUS_LENGTH = 2048;

type Fields = Record<string, unknown>;

class InvalidOptionsError extends Error {
  constructor(module: string, message: string) {
    super(`[${module}] Invalid options: ${message}`);
    this.name = 'InvalidOptionsError';
  }
}

/**
 * Validates issuer options at boot. Throws with the name of the offending
 * option; never includes key material in the message.
 */
export function assertAuthModuleOptions(options: unknown): asserts options is AuthModuleOptions {
  const fail = (message: string): never => {
    throw new InvalidOptionsError('AuthenticationModule', message);
  };
  const o = asObject(options, fail);

  requireNonEmptyString(o, 'issuer', fail);
  requireNonEmptyString(o, 'audience', fail);
  requireExpiresIn(o, 'accessTokenExpiresIn', fail);
  requireExpiresIn(o, 'refreshTokenExpiresIn', fail);

  const privateKey = parseKey(o, 'privateKey', createPrivateKey, fail);
  const publicKey = parseKey(o, 'publicKey', createPublicKey, fail);
  requireStrongRsa(privateKey, 'privateKey', fail);
  requireStrongRsa(publicKey, 'publicKey', fail);

  const derived = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const given = publicKey.export({ type: 'spki', format: 'der' });
  if (!derived.equals(given)) fail('publicKey does not match privateKey');
}

/** Validates resource-server (client) options at boot. */
export function assertAuthClientModuleOptions(
  options: unknown,
): asserts options is AuthClientModuleOptions {
  const fail = (message: string): never => {
    throw new InvalidOptionsError('AuthenticationClientModule', message);
  };
  const o = asObject(options, fail);

  requireNonEmptyString(o, 'issuer', fail);
  requireNonEmptyString(o, 'audience', fail);

  if (o.publicKey === undefined && o.jwksUrl === undefined) {
    fail('either publicKey or jwksUrl must be provided');
  }
  if (o.publicKey !== undefined) {
    requireStrongRsa(parseKey(o, 'publicKey', createPublicKey, fail), 'publicKey', fail);
  }
  if (o.jwksUrl !== undefined) requireJwksUrl(o, fail);
}

function asObject(options: unknown, fail: (m: string) => never): Fields {
  if (typeof options !== 'object' || options === null) fail('options must be an object');
  return options as Fields;
}

function requireNonEmptyString(o: Fields, field: string, fail: (m: string) => never): void {
  const value = o[field];
  if (typeof value !== 'string' || value.trim() === '') {
    fail(`${field} must be a non-empty string`);
  }
}

/**
 * Timespans jsonwebtoken (vercel/ms) reads as at least one second. Digit-only
 * strings are milliseconds there ("900" = 0.9 s), so they are rejected, as are
 * negative values and ms units.
 */
const TIMESPAN =
  /^\d+(?:\.\d+)?\s*(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?|y|yrs?|years?)$/i;

function requireExpiresIn(o: Fields, field: string, fail: (m: string) => never): void {
  const value = o[field];
  const valid =
    (typeof value === 'string' && TIMESPAN.test(value.trim())) ||
    (typeof value === 'number' && Number.isFinite(value) && value > 0);
  if (!valid) fail(`${field} must be a positive number of seconds or a timespan string like "15m"`);
}

function parseKey(
  o: Fields,
  field: string,
  parse: (key: string) => KeyObject,
  fail: (m: string) => never,
): KeyObject {
  const value = o[field];
  if (typeof value !== 'string' || value.trim() === '') fail(`${field} must be a PEM string`);
  const pem = value as string;
  if (pem.includes('\\n') && !pem.includes('\n')) {
    fail(`${field} contains literal "\\n" sequences; replace them with real newlines`);
  }
  try {
    return parse(pem);
  } catch {
    return fail(`${field} is not a valid PEM key`);
  }
}

function requireStrongRsa(key: KeyObject, field: string, fail: (m: string) => never): void {
  if (key.asymmetricKeyType !== 'rsa') fail(`${field} must be an RSA key (RS256)`);
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (bits < MIN_RSA_MODULUS_LENGTH) {
    fail(`${field} RSA modulus is ${bits} bits; at least ${MIN_RSA_MODULUS_LENGTH} required`);
  }
}

function requireJwksUrl(o: Fields, fail: (m: string) => never): void {
  let url: URL;
  try {
    url = new URL(String(o.jwksUrl));
  } catch {
    return fail('jwksUrl must be a valid URL');
  }
  if (url.protocol !== 'https:' && o.allowInsecureJwksUrl !== true) {
    fail('jwksUrl must use https (set allowInsecureJwksUrl: true only for local development)');
  }
}
