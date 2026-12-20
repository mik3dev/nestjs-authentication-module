import type { BreachChecker } from './hibp';
import { MAX_PASSWORD_BYTES, nfkc } from './normalize';
import { readOwnOptions } from './own-options';

export type PasswordProblem = 'too_short' | 'too_long' | 'contains_forbidden_word' | 'breached';

export interface PasswordCheckResult {
  ok: boolean;
  problems: PasswordProblem[];
}

export interface PasswordPolicyOptions {
  /** Default 8; integer >= 1. */
  minLength?: number;
  /** Default 64; integer >= 64, >= minLength and <= 1024. */
  maxLength?: number;
  /** Context words (username, email local part...). Words under 4 code points are ignored. */
  forbiddenWords?: readonly string[];
  breachChecker?: BreachChecker;
}

const OPTIONS_ERROR = 'invalid password policy options';
const MIN_FORBIDDEN_WORD = 4;
const MAX_LENGTH_FLOOR = 64;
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
  readonly breachChecker: BreachChecker | undefined;
}

function intOption(value: unknown, fallback: number, min: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min) return fail();
  return value;
}

/** Array.isArray that fails with the constant message (it throws on a revoked Proxy). */
function isArray(value: unknown): boolean {
  try {
    return Array.isArray(value);
  } catch {
    return fail();
  }
}

const codePoints = (s: string): number => Array.from(s).length;

function resolve(options: unknown): ResolvedPolicy {
  const input = options === undefined ? {} : options;
  if (typeof input !== 'object' || input === null || isArray(input)) return fail();
  const o = readOwnOptions(input, OPTION_KEYS, fail);
  const minLength = intOption(o.minLength, 8, 1);
  const maxLength = intOption(o.maxLength, MAX_LENGTH_FLOOR, MAX_LENGTH_FLOOR);
  if (maxLength > MAX_PASSWORD_BYTES) return fail();
  if (maxLength < minLength) return fail();

  const words: string[] = [];
  if (o.forbiddenWords !== undefined) {
    if (!isArray(o.forbiddenWords)) return fail();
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
  if (checker !== undefined) {
    if (typeof checker !== 'object' || checker === null) return fail();
    let callable: boolean;
    try {
      // Inside the try: a revoked Proxy or a throwing getter throws here.
      callable = typeof (checker as BreachChecker).isBreached === 'function';
    } catch {
      return fail();
    }
    if (!callable) return fail();
  }
  return { minLength, maxLength, words, breachChecker: checker as BreachChecker | undefined };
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

  if (problems.length === 0 && policy.breachChecker !== undefined) {
    if (await policy.breachChecker.isBreached(password)) problems.push('breached');
  }
  return { ok: problems.length === 0, problems };
}
