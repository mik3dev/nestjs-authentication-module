/** Single source of truth: signing algorithm -> key type, curve and minimum size. */
export const SIGNING_ALGORITHMS = ['Ed25519', 'ES256', 'ES384', 'PS256', 'RS256', 'ML-DSA-65'] as const;
/** One of the allow-listed signing algorithms (see `SIGNING_ALGORITHMS`). */
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

/** RFC 9864 fully-specified identifier (not the deprecated polymorphic `EdDSA`). */
export const DEFAULT_ALGORITHM: SigningAlgorithm = 'Ed25519';

/** Smallest accepted RSA modulus in bits; a smaller RSA key is refused. */
export const MIN_RSA_MODULUS_LENGTH = 2048;
/** Smallest accepted RSA public exponent (FIPS 186-5). */
export const MIN_RSA_PUBLIC_EXPONENT = 65_537n;
/** RSA modulus in bits below which a key is accepted with a warning (2048-3071 bits). */
export const RECOMMENDED_RSA_MODULUS_LENGTH = 3072;

/**
 * Lifecycle of a key: `next` (published, not signing yet), `active` (signs) or `retiring` (verifies only).
 */
export type KeyStatus = 'next' | 'active' | 'retiring';
export const KEY_STATUSES: readonly KeyStatus[] = ['next', 'active', 'retiring'];

export interface AlgorithmSpec {
  /** node:crypto `asymmetricKeyType` the alg requires. */
  readonly keyType: 'ed25519' | 'ec' | 'rsa' | 'ml-dsa-65';
  /** Required EC curve in node:crypto naming (EC algs only). */
  readonly curve?: string;
  /** Matching JWK `crv` (EC algs only). */
  readonly jwkCurve?: string;
}

export const ALGORITHM_SPECS: Readonly<Record<SigningAlgorithm, AlgorithmSpec>> = {
  Ed25519: { keyType: 'ed25519' },
  ES256: { keyType: 'ec', curve: 'prime256v1', jwkCurve: 'P-256' },
  ES384: { keyType: 'ec', curve: 'secp384r1', jwkCurve: 'P-384' },
  PS256: { keyType: 'rsa' },
  RS256: { keyType: 'rsa' },
  'ML-DSA-65': { keyType: 'ml-dsa-65' },
};

export function isSigningAlgorithm(value: unknown): value is SigningAlgorithm {
  return typeof value === 'string' && (SIGNING_ALGORITHMS as readonly string[]).includes(value);
}

/** Infers the alg from a key's type/curve; undefined when the key is not allow-listed. */
export function inferAlgorithm(
  keyType: string | undefined,
  curve: string | undefined,
): SigningAlgorithm | undefined {
  if (keyType === 'ed25519') return 'Ed25519';
  if (keyType === 'rsa') return 'RS256';
  if (keyType === 'ml-dsa-65') return 'ML-DSA-65';
  if (keyType === 'ec') {
    return SIGNING_ALGORITHMS.find(
      a => ALGORITHM_SPECS[a].keyType === 'ec' && ALGORITHM_SPECS[a].curve === curve,
    );
  }
  return undefined;
}
