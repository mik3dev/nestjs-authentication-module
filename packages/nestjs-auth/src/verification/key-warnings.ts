import type { Logger } from '@nestjs/common';
import type { ManagedKey } from '@mik3dev/auth-crypto';

/** Logs each key's import warnings (for example RSA < 3072). Kids are public thumbprints. */
export function logKeyWarnings(logger: Logger, keys: readonly ManagedKey[]): void {
  for (const key of keys) {
    for (const warning of key.warnings) logger.warn(`Key ${key.kid}: ${warning}`);
  }
}
