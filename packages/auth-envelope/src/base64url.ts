const B64URL_RE = /^[A-Za-z0-9_-]*$/;

/** Unpadded base64url length of `bytes` bytes. */
export const encodedLength = (bytes: number): number => Math.ceil((bytes * 4) / 3);

/**
 * Strict canonical unpadded base64url decode of a string that must hold between `min` and `max`
 * bytes. The length is checked before decoding; the result must re-encode to the input
 * (rejects `=` padding, stray characters and non-zero trailing bits). Returns `undefined` on any
 * mismatch and never throws.
 */
export function decodeCanonical(value: string, min: number, max: number = min): Buffer | undefined {
  if (value.length < encodedLength(min) || value.length > encodedLength(max)) return undefined;
  if (!B64URL_RE.test(value)) return undefined;
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length < min || decoded.length > max || decoded.toString('base64url') !== value) {
    decoded.fill(0);
    return undefined;
  }
  return decoded;
}
