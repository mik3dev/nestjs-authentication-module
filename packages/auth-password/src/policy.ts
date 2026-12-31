import type { BreachChecker } from './hibp';
import { MAX_PASSWORD_BYTES, nfkc } from './normalize';
import { isArray, readOwnOptions } from './own-options';

/** Why a password failed the policy. */
export type PasswordProblem = 'too_short' | 'too_long' | 'contains_forbidden_word' | 'breached';

/** Outcome of `checkPassword`. */
export interface PasswordCheckResult {
  /** True when `problems` is empty. */
  ok: boolean;
  /** Every problem found; empty when the password passes. */
  problems: PasswordProblem[];
}

/** Options for `checkPassword`. Unknown keys are rejected. */
export interface PasswordPolicyOptions {
  /** Default 15 (a password as the only factor); integer >= 1. Use 8 or more behind a second factor. */
  minLength?: number;
  /** Default 64; integer >= 64, >= minLength and <= 1024. */
  maxLength?: number;
  /** Context words (username, email local part...). Words under 4 code points are ignored. */
  forbiddenWords?: readonly string[];
  /** Optional breach lookup, for example `hibpBreachChecker()`. Without one no breach check runs. */
  breachChecker?: BreachChecker;
}

const OPTIONS_ERROR = 'invalid password policy options';
const MIN_FORBIDDEN_WORD = 4;
const MAX_LENGTH_FLOOR = 64;

/**
 * The lengths `checkPassword` applies when the options leave them out, in code points after NFKC:
 * use them in messages and hints instead of repeating the numbers. 15 is the NIST SP 800-63B-4
 * minimum for a password as the only factor; behind a second factor 8 is enough.
 */
export const DEFAULT_PASSWORD_POLICY: Readonly<{
  /** Shortest accepted password. */
  minLength: number;
  /** Longest accepted password. */
  maxLength: number;
}> = Object.freeze({ minLength: 15, maxLength: MAX_LENGTH_FLOOR });
const OPTION_KEYS: ReadonlySet<PropertyKey> = new Set([
  'minLength',
  'maxLength',
  'forbiddenWords',
  'breachChecker',
]);

const fail = (): never => {
  throw new Error(OPTIONS_ERROR);
};

interface ResolvedPolicy {
  readonly minLength: number;
  readonly maxLength: number;
  readonly words: readonly string[];
  /** The validated isBreached, read once and bound to its checker (a getter cannot swap it later). */
  readonly isBreached: ((password: string) => Promise<boolean>) | undefined;
}

function intOption(value: unknown, fallback: number, min: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min) return fail();
  return value;
}

const codePoints = (s: string): number => Array.from(s).length;

function resolve(options: unknown): ResolvedPolicy {
  const input = options === undefined ? {} : options;
  if (typeof input !== 'object' || input === null || isArray(input, fail)) return fail();
  const o = readOwnOptions(input, OPTION_KEYS, fail);
  const minLength = intOption(o.minLength, DEFAULT_PASSWORD_POLICY.minLength, 1);
  const maxLength = intOption(o.maxLength, DEFAULT_PASSWORD_POLICY.maxLength, MAX_LENGTH_FLOOR);
  if (maxLength > MAX_PASSWORD_BYTES) return fail();
  if (maxLength < minLength) return fail();

  const words: string[] = [];
  if (o.forbiddenWords !== undefined) {
    if (!isArray(o.forbiddenWords, fail)) return fail();
    // Array.from visits holes as undefined, so a sparse array fails the type check. A throwing
    // Proxy trap, index or length getter fails with the constant message too.
    let list: string[];
    try {
      list = Array.from(o.forbiddenWords as unknown[], (w) =>
        typeof w === 'string' ? nfkc(w).toLowerCase() : fail(),
      );
    } catch {
      return fail();
    }
    // A plain loop, not .filter: species / Array.prototype.constructor pollution cannot redirect it.
    for (const w of list) if (codePoints(w) >= MIN_FORBIDDEN_WORD) words.push(w);
  }

  const checker = o.breachChecker;
  let isBreached: ResolvedPolicy['isBreached'];
  if (checker !== undefined) {
    if (typeof checker !== 'object' || checker === null) return fail();
    let fn: unknown;
    try {
      // Read once, inside the try: a revoked Proxy or a throwing getter gives the constant error.
      fn = (checker as BreachChecker).isBreached;
    } catch {
      return fail();
    }
    if (typeof fn !== 'function') return fail();
    // Reflect.apply, not fn.bind / fn.call: an own or polluted bind / call cannot redirect it.
    isBreached = (password) => Reflect.apply(fn, checker, [password]) as Promise<boolean>;
  }
  return { minLength, maxLength, words, isBreached };
}

/** NIST SP 800-63B style policy: length only (code points after NFKC), no composition rules. */
export async function checkPassword(
  password: string,
  options?: PasswordPolicyOptions,
): Promise<PasswordCheckResult> {
  const policy = resolve(options);
  // Lone surrogates are not valid text (they would hash as U+FFFD): same result as non-string input.
  if (typeof password !== 'string' || !password.isWellFormed()) {
    return { ok: false, problems: ['too_short'] };
  }
  // After NFKC, UTF-8 bytes >= UTF-16 code units before / 2 (composed output is never ASCII, so
  // each composed code point keeps >= 2 bytes; Hangul LVT 3 units -> 3 bytes): this long is over the cap.
  if (password.length > MAX_PASSWORD_BYTES * 2) return { ok: false, problems: ['too_long'] };

  const normalized = nfkc(password);
  const problems: PasswordProblem[] = [];
  const length = codePoints(normalized);
  if (Buffer.byteLength(normalized, 'utf8') > MAX_PASSWORD_BYTES || length > policy.maxLength) {
    problems.push('too_long');
  } else if (length < policy.minLength) {
    problems.push('too_short');
  }
  const lower = normalized.toLowerCase();
  if (policy.words.some((w) => lower.includes(w))) problems.push('contains_forbidden_word');

  if (problems.length === 0 && policy.isBreached !== undefined) {
    const breached: unknown = await policy.isBreached(normalized);
    // A broken checker (no answer, a count) must not pass as "not breached".
    if (typeof breached !== 'boolean') throw new Error('breach check failed');
    if (breached) problems.push('breached');
  }
  return { ok: problems.length === 0, problems };
}
