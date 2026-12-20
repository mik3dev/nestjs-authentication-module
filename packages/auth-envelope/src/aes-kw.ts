import crypto from 'node:crypto';

// AES-256 Key Wrap, RFC 3394 (default IV A6A6A6A6A6A6A6A6), via OpenSSL `id-aes256-wrap`.
const ALGORITHM = 'id-aes256-wrap';
const DEFAULT_IV = Buffer.from('A6A6A6A6A6A6A6A6', 'hex');

/** Wraps `data` (a multiple of 8 bytes, >= 16) under a 32-byte `kek`. */
export function aesKwWrap(kek: Buffer, data: Buffer): Buffer {
  const cipher = crypto.createCipheriv(ALGORITHM, kek, DEFAULT_IV);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

/** Unwraps under a 32-byte `kek`; `undefined` when the RFC 3394 integrity check fails. Never throws. */
export function aesKwUnwrap(kek: Buffer, wrapped: Buffer): Buffer | undefined {
  let head: Buffer | undefined;
  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, kek, DEFAULT_IV);
    head = decipher.update(wrapped);
    return Buffer.concat([head, decipher.final()]);
  } catch {
    return undefined;
  } finally {
    head?.fill(0);
  }
}
