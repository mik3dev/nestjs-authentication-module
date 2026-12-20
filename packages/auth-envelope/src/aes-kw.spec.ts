import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { aesKwUnwrap, aesKwWrap } from './aes-kw';

// RFC 3394 §4.6: wrap 256 bits of key data with a 256-bit KEK (published vector).
const KEK = Buffer.from('000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F', 'hex');
const DATA = Buffer.from('00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F', 'hex');
const WRAPPED = Buffer.from(
  '28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21',
  'hex',
);

describe('AES-256-KW (RFC 3394)', () => {
  it('matches the RFC 3394 §4.6 vector', () => {
    expect(aesKwWrap(KEK, DATA).equals(WRAPPED)).toBe(true);
    expect(aesKwUnwrap(KEK, WRAPPED)?.equals(DATA)).toBe(true);
  });

  it('returns undefined when the integrity check fails', () => {
    const tampered = Buffer.from(WRAPPED);
    tampered[5] = (tampered[5] as number) ^ 1;
    expect(aesKwUnwrap(KEK, tampered)).toBeUndefined();
    expect(aesKwUnwrap(randomBytes(32), WRAPPED)).toBeUndefined();
  });

  it('returns undefined for a wrong-length input', () => {
    expect(aesKwUnwrap(KEK, WRAPPED.subarray(0, 39))).toBeUndefined();
  });
});
