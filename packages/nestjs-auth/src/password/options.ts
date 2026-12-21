import {
  checkPassword,
  createPasswordHasher,
  hibpBreachChecker,
  type HibpOptions,
  type PasswordHasherOptions,
  type PasswordPolicyOptions,
} from '@mik3dev/auth-password';
import { zeroSecretFields } from '../zero-secrets';
import { PasswordService } from './password.service';

/** Options for `PasswordModule.register` (also the `registerAsync` factory's result). */
export interface PasswordModuleOptions {
  /** Argon2id cost, peppers and concurrency; see `createPasswordHasher`. */
  hasher?: PasswordHasherOptions;
  /** Policy options; the breach checker comes from `breachCheck`, not from here. */
  policy?: Omit<PasswordPolicyOptions, 'breachChecker'>;
  /** Default off (no network). `{}` enables HIBP with its defaults (fail-open). */
  breachCheck?: false | HibpOptions;
}

const OPTIONS_ERROR = 'invalid password module options';
const KEYS: ReadonlySet<PropertyKey> = new Set(['hasher', 'policy', 'breachCheck']);

const fail = (): never => {
  throw new Error(OPTIONS_ERROR);
};

/** Throws the constant options error (also used for a hostile `registerAsync` factory result). */
export const invalidOptions = fail;

// Array.isArray throws on a revoked Proxy: every caller runs it inside a try that maps to fail().
const isObject = (value: unknown): value is object =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Own-property snapshot: unknown own string / symbol keys fail; inherited values read as absent. */
function readOwn(o: unknown): Record<'hasher' | 'policy' | 'breachCheck', unknown> {
  try {
    if (!isObject(o)) return fail();
    if (!Reflect.ownKeys(o).every(k => KEYS.has(k))) return fail();
    const get = (k: string): unknown =>
      Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined;
    return { hasher: get('hasher'), policy: get('policy'), breachCheck: get('breachCheck') };
  } catch {
    return fail();
  }
}

/** A revoked Proxy or a throwing getPrototypeOf trap gives the constant error, not a raw throw. */
function isPlainObject(value: unknown): value is object {
  try {
    if (!isObject(value)) return false;
    const proto: unknown = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
  } catch {
    return fail();
  }
}

/**
 * Null-prototype snapshot of every own key of the caller's policy (unknown keys are kept, so
 * auth-password rejects them). `breachChecker` comes from `breachCheck`, never from here.
 */
function snapshotPolicy(policy: unknown): Record<PropertyKey, unknown> {
  if (policy === undefined) return Object.create(null) as Record<PropertyKey, unknown>;
  const out = Object.create(null) as Record<PropertyKey, unknown>;
  try {
    if (!isObject(policy)) return fail();
    for (const k of Reflect.ownKeys(policy)) {
      if (k === 'breachChecker') return fail();
      const value: unknown = (policy as Record<PropertyKey, unknown>)[k];
      // Arrays (forbiddenWords) are copied: a later change to the caller's array cannot alter it.
      out[k] = Array.isArray(value) ? Object.freeze(Array.from(value as unknown[])) : value;
    }
  } catch {
    return fail();
  }
  return out;
}

/** Build-time choices that are not user options. */
export interface BuildOptions {
  /** registerAsync: zero the factory result's pepper secrets once the hasher has copied them. */
  zeroPeppers?: boolean;
}

/** Validates the module options and builds the service; the options object is not retained. */
export async function buildPasswordService(
  options: unknown,
  build: BuildOptions = {},
): Promise<PasswordService> {
  try {
    return await buildService(options);
  } finally {
    // On success and on every failure (even before the hasher copied the pepper).
    if (build.zeroPeppers === true) zeroSecretFields(options, ['hasher', 'peppers'], ['secret']);
  }
}

async function buildService(options: unknown): Promise<PasswordService> {
  const o = readOwn(options);
  const { breachCheck } = o;
  // Evaluated once: a Proxy whose getPrototypeOf changes between reads cannot pass validation
  // and then skip the checker.
  const hibp = breachCheck !== undefined && breachCheck !== false;
  if (hibp && !isPlainObject(breachCheck)) fail();
  // Policy and HIBP are validated before the hasher, so a bad option never leaves a pepper copy.
  const policy = snapshotPolicy(o.policy);
  // Boot validation through auth-password itself (its constant message); no breach checker, so
  // no network. Problems for the probe are fine: only a throw means invalid options.
  await checkPassword('boot-probe', policy as PasswordPolicyOptions);
  if (hibp) {
    policy.breachChecker = hibpBreachChecker(breachCheck as HibpOptions);
  }
  const hasher = createPasswordHasher(o.hasher as PasswordHasherOptions | undefined);
  return new PasswordService(hasher, Object.freeze(policy) as PasswordPolicyOptions);
}
