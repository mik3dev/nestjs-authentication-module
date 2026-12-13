import type { PublicJwk, ManagedKey } from './keys';

/** Public JWKS for the given keys. Copies, so callers cannot mutate store state. */
export function toPublicJwks(keys: readonly ManagedKey[]): { keys: PublicJwk[] } {
  return { keys: keys.map(key => ({ ...key.publicJwk })) };
}
