import { PUBLIC_MEMBERS } from './jwk-members';
import type { PublicJwk, ManagedKey } from './keys';

/**
 * Public JWKS for the given keys. Built from a whitelist, so a custom KeyStore whose publicJwk
 * carries private or extra members cannot publish them; kid/alg/use come from the key itself.
 */
export function toPublicJwks(keys: readonly ManagedKey[]): {
  /** The public JWK of every key. */
  keys: PublicJwk[];
} {
  return {
    keys: keys.map(key => {
      const source = key.publicJwk as unknown as Record<string, unknown>;
      const members: Record<string, string> = {};
      for (const m of PUBLIC_MEMBERS) {
        const v = source[m];
        if (typeof v === 'string') members[m] = v;
      }
      return { ...members, kid: key.kid, alg: key.alg, use: 'sig' } as unknown as PublicJwk;
    }),
  };
}
