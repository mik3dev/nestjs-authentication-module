import * as crypto from 'node:crypto';

let supported: boolean | undefined;

/** Mirrors auth-password's runtime gate: native `crypto.argon2` (Node >= 24.7). Memoized. */
export function argon2Supported(): boolean {
  supported ??= typeof (crypto as { argon2?: unknown }).argon2 === 'function';
  return supported;
}
