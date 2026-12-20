import crypto from 'node:crypto';

export const AVAILABILITY_MESSAGE =
  '@mik3dev/auth-envelope requires Node >= 24.7.0 with OpenSSL >= 3.5 (ML-KEM)';

let available: boolean | undefined;

function probe(): boolean {
  const c = crypto as { encapsulate?: unknown; decapsulate?: unknown };
  if (typeof c.encapsulate !== 'function' || typeof c.decapsulate !== 'function') return false;
  try {
    crypto.generateKeyPairSync('ml-kem-768');
    return true;
  } catch {
    return false;
  }
}

/**
 * Throws when this Node lacks ML-KEM-768 or `crypto.encapsulate` (Node < 24.7.0).
 * Probed on first call, then memoized: importing the package does no work.
 */
export function assertAvailable(): void {
  available ??= probe();
  if (!available) throw new Error(AVAILABILITY_MESSAGE);
}
