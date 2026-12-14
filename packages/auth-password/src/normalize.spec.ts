import { describe, expect, it } from 'vitest';
import { MAX_PASSWORD_BYTES, nfkc, normalizePassword } from './normalize';

describe('normalizePassword', () => {
  it('maps composed and decomposed forms to the same bytes', () => {
    const composed = normalizePassword('é');
    const decomposed = normalizePassword('é');
    expect(composed).toBeDefined();
    expect(composed?.equals(decomposed as Buffer)).toBe(true);
  });

  it('applies compatibility mapping (NFKC)', () => {
    expect(normalizePassword('ﬁ')?.toString('utf8')).toBe('fi');
    expect(nfkc('ﬁ')).toBe('fi');
  });

  it.each<[unknown, string]>([
    ['', 'empty'],
    [42, 'number'],
    [undefined, 'undefined'],
    [null, 'null'],
  ])('rejects %j (%s)', (input: unknown) => {
    expect(normalizePassword(input)).toBeUndefined();
  });

  it('rejects lone surrogates (they would collide as U+FFFD)', () => {
    expect(normalizePassword('\uD800x')).toBeUndefined();
    expect(normalizePassword('\uDC00x')).toBeUndefined();
    expect(normalizePassword('ok😀')).toBeDefined();
  });

  it('accepts exactly 1024 bytes and rejects 1025', () => {
    expect(MAX_PASSWORD_BYTES).toBe(1024);
    expect(normalizePassword('a'.repeat(1024))?.length).toBe(1024);
    expect(normalizePassword('a'.repeat(1025))).toBeUndefined();
  });

  it('measures UTF-8 bytes, not characters', () => {
    expect(normalizePassword('€'.repeat(341))?.length).toBe(1023);
    expect(normalizePassword('€'.repeat(342))).toBeUndefined();
  });

  it('rejects very long input without normalizing it', () => {
    expect(normalizePassword('a'.repeat(1_000_000))).toBeUndefined();
  });
});
