import {
  checkPassword,
  createPasswordHasher,
  hibpBreachChecker,
  type HibpOptions,
  type PasswordHasher,
  type PasswordHasherOptions,
  type PasswordPolicyOptions,
} from '@mik3dev/auth-password';
import { PasswordService } from './password.service';

/** Options for `PasswordModule.register` (also the `registerAsync` factory's result). */
export interface PasswordModuleOptions {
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

const isObject = (value: unknown): value is object =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Own-property snapshot: unknown own string / symbol keys fail; inherited values read as absent. */
function readOwn(o: unknown): Record<'hasher' | 'policy' | 'breachCheck', unknown> {
  if (!isObject(o)) return fail();
  try {
    if (!Reflect.ownKeys(o).every(k => KEYS.has(k))) return fail();
    const get = (k: string): unknown =>
      Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined;
    return { hasher: get('hasher'), policy: get('policy'), breachCheck: get('breachCheck') };
  } catch {
    return fail();
  }
}

function isPlainObject(value: unknown): value is object {
  if (!isObject(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Null-prototype snapshot of every own key of the caller's policy (unknown keys are kept, so
 * auth-password rejects them). `breachChecker` comes from `breachCheck`, never from here.
 */
function snapshotPolicy(policy: unknown): Record<PropertyKey, unknown> {
  if (policy === undefined) return Object.create(null) as Record<PropertyKey, unknown>;
  if (!isObject(policy)) return fail();
  const out = Object.create(null) as Record<PropertyKey, unknown>;
  try {
    for (const k of Reflect.ownKeys(policy)) {
      if (k === 'breachChecker') return fail();
      out[k] = (policy as Record<PropertyKey, unknown>)[k];
    }
  } catch {
    return fail();
  }
  return out;
}

/** Best effort: zero every byte-array pepper secret of a factory result the module was handed. */
function zeroPeppers(hasher: unknown): void {
  try {
    if (!isObject(hasher) || !Object.hasOwn(hasher, 'peppers')) return;
    const peppers: unknown = (hasher as { peppers?: unknown }).peppers;
    if (!Array.isArray(peppers)) return;
    for (const entry of Array.from(peppers as unknown[])) {
      if (!isObject(entry) || !Object.hasOwn(entry, 'secret')) continue;
      const secret: unknown = (entry as { secret?: unknown }).secret;
      if (secret instanceof Uint8Array) secret.fill(0);
    }
  } catch {
    // Best effort only: a throwing getter or Proxy trap must not mask the boot result.
  }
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
  const o = readOwn(options);
  let hasher: PasswordHasher;
  try {
    hasher = createPasswordHasher(o.hasher as PasswordHasherOptions | undefined);
  } finally {
    if (build.zeroPeppers === true) zeroPeppers(o.hasher);
  }
  const { breachCheck } = o;
  if (breachCheck !== undefined && breachCheck !== false && !isPlainObject(breachCheck)) fail();
  const policy = snapshotPolicy(o.policy);
  // Boot validation through auth-password itself (its constant message); no breach checker, so
  // no network. Problems for the probe are fine: only a throw means invalid options.
  await checkPassword('boot-probe', policy as PasswordPolicyOptions);
  if (isPlainObject(breachCheck))
    policy.breachChecker = hibpBreachChecker(breachCheck as HibpOptions);
  return new PasswordService(hasher, Object.freeze(policy) as PasswordPolicyOptions);
}
