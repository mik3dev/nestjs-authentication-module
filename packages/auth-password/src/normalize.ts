/** Maximum password length in UTF-8 bytes, measured after NFKC normalization. */
export const MAX_PASSWORD_BYTES = 1024;

export function nfkc(s: string): string {
  return s.normalize('NFKC');
}

/**
 * NFKC-normalizes a password and returns its UTF-8 bytes. Returns `undefined`
 * for non-strings, empty strings, non-well-formed strings (lone surrogates), and anything over MAX_PASSWORD_BYTES.
 */
export function normalizePassword(input: unknown): Buffer | undefined {
  if (typeof input !== 'string' || input.length === 0) return undefined;
  // Cheap pre-bound before normalizing hostile input: after NFKC, UTF-8 bytes >= UTF-16 code
  // units before / 2 (composed output is never ASCII, so each composed code point keeps >= 2
  // bytes; Hangul LVT 3 units -> 3 bytes), so anything this long is over the byte cap anyway.
  if (input.length > MAX_PASSWORD_BYTES * 2) return undefined;
  // A lone surrogate would encode as U+FFFD, so distinct passwords could hash identically.
  if (!input.isWellFormed()) return undefined;
  const bytes = Buffer.from(nfkc(input), 'utf8');
  if (bytes.length === 0 || bytes.length > MAX_PASSWORD_BYTES) return undefined;
  return bytes;
}
