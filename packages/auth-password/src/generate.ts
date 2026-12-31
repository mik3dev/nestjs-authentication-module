import { randomInt } from 'node:crypto';
import { EFF_LARGE_WORDLIST } from './eff-wordlist';
import { nfkc } from './normalize';
import { isArray, readOwnOptions } from './own-options';

const OPTIONS_ERROR = 'invalid password generator options';

const DEFAULT_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const DEFAULT_LENGTH = 20;
const MIN_LENGTH = 8;
const MAX_LENGTH = 1024;
const MAX_SYMBOLS = 1024;
const DEFAULT_WORDS = 6;
const MIN_WORDS = 4;
const MAX_WORDS = 64;
const DEFAULT_SEPARATOR = '-';
const MAX_SEPARATOR_CODE_POINTS = 8;

const PASSWORD_KEYS: ReadonlySet<PropertyKey> = new Set(['length', 'alphabet']);
const PASSPHRASE_KEYS: ReadonlySet<PropertyKey> = new Set(['words', 'separator']);

/** Options for `generatePassword`. Unknown keys are rejected. */
export interface PasswordGeneratorOptions {
  /** Output length in code points, 8-1024. Default 20. */
  readonly length?: number;
  /**
   * Symbols to draw from (2-1024 unique code points). Default A-Z a-z 0-9. Rejected when NFKC would
   * change a symbol, alone or next to another (such as a letter and a combining accent).
   */
  readonly alphabet?: string;
}

/** Options for `generatePassphrase`. Unknown keys are rejected. */
export interface PassphraseGeneratorOptions {
  /**
   * Number of words, 4-64. Default 6. With 7 or more the result can be longer than the 64
   * characters the default policy allows (EFF words have up to 9): raise its `maxLength`.
   */
  readonly words?: number;
  /** Joiner, well-formed, at most 8 code points (empty allowed). Default '-'. */
  readonly separator?: string;
}

const fail = (): never => {
  throw new Error(OPTIONS_ERROR);
};

function readOptions(options: unknown, allowed: ReadonlySet<PropertyKey>): Record<string, unknown> {
  // No early `{}`: a polluted Object.prototype.length / alphabet would be read from it.
  const o = options === undefined ? {} : options;
  if (typeof o !== 'object' || o === null || isArray(o, fail)) return fail();
  return readOwnOptions(o, allowed, fail);
}

function intOption(value: unknown, fallback: number, min: number, max: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    return fail();
  }
  return value;
}

/** Uniform pick of `count` items; every index comes from crypto.randomInt (no modulo bias). */
function pick<T>(items: readonly T[], count: number): T[] {
  const out: T[] = [];
  for (let i = 0; i < count; i++) out.push(items[randomInt(items.length)] as T);
  return out;
}

/**
 * True when two symbols merge or swap under NFKC once they are neighbours ('e' + U+0301 = 'é'):
 * the password would lose length and entropy. Checking every pair covers every sequence, and an
 * ASCII symbol never changes what precedes it.
 * Quadratic in the non-ASCII symbols, which is why MAX_SYMBOLS exists.
 */
function changesInSequence(symbols: readonly string[]): boolean {
  return symbols.some((next) => {
    if (next <= '\x7F') return false;
    // Array.from (not .map): species / Array.prototype.constructor pollution cannot redirect it.
    const pairs = Array.from(symbols, (s) => s + next).join('');
    return nfkc(pairs) !== pairs;
  });
}

/**
 * Random password drawn uniformly (`crypto.randomInt`) from the alphabet.
 * Throws `invalid password generator options` on bad options.
 */
export function generatePassword(options?: PasswordGeneratorOptions): string {
  const o = readOptions(options, PASSWORD_KEYS);
  const length = intOption(o.length, DEFAULT_LENGTH, MIN_LENGTH, MAX_LENGTH);
  if (o.alphabet !== undefined && typeof o.alphabet !== 'string') fail();
  const alphabet = (o.alphabet as string | undefined) ?? DEFAULT_ALPHABET;
  if (!alphabet.isWellFormed()) fail();
  const symbols = Array.from(new Set(Array.from(alphabet)));
  // Passwords are NFKC-normalized downstream: every symbol must survive it unchanged and stay distinct.
  if (symbols.some((s) => nfkc(s) !== s)) fail();
  if (symbols.length < 2 || symbols.length > MAX_SYMBOLS) fail();
  if (changesInSequence(symbols)) fail();
  return pick(symbols, length).join('');
}

/**
 * Random passphrase of words from the EFF large wordlist, drawn uniformly.
 * Throws `invalid password generator options` on bad options.
 */
export function generatePassphrase(options?: PassphraseGeneratorOptions): string {
  const o = readOptions(options, PASSPHRASE_KEYS);
  const words = intOption(o.words, DEFAULT_WORDS, MIN_WORDS, MAX_WORDS);
  if (o.separator !== undefined && typeof o.separator !== 'string') fail();
  const separator = (o.separator as string | undefined) ?? DEFAULT_SEPARATOR;
  // A lone surrogate would make a passphrase that no hasher or policy accepts.
  if (!separator.isWellFormed()) fail();
  if (Array.from(separator).length > MAX_SEPARATOR_CODE_POINTS) fail();
  return pick(EFF_LARGE_WORDLIST, words).join(separator);
}
