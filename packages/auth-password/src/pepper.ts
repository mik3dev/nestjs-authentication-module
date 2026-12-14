import crypto from 'node:crypto';

/** Argon2 message for a peppered hash: HMAC-SHA-256(secret, normalizedPassword), 32 bytes. */
export function applyPepper(secret: Buffer, password: Buffer): Buffer {
  return crypto.createHmac('sha256', secret).update(password).digest();
}
