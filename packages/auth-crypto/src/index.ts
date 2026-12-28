/**
 * Framework-agnostic JWT signing and verification over `jose`: key import, key stores, JWKS, `signJwt` / `verifyJwt`.
 *
 * @module @mik3dev/auth-crypto
 */
export {
  SIGNING_ALGORITHMS,
  type KeyStatus,
  type SigningAlgorithm,
} from './algorithms';
export { KeyError, KeysUnavailableError, TokenError } from './errors';
export {
  assertDistinctKeys,
  importKey,
  type KeyInput,
  type ManagedKey,
  type PublicJwk,
} from './keys';
export {
  MemoryKeyStore,
  StaticKeyStore,
  type KeyStore,
  type MemoryKeyStoreOptions,
} from './key-store';
export {
  keyStoreResolver,
  localKeyResolver,
  signJwt,
  verifyJwt,
  type ExpiresIn,
  type JwsHeaderLike,
  type KeyResolver,
  type SignOptions,
  type TypRule,
  type VerifyOptions,
} from './jwt';
export { toPublicJwks } from './jwks';
export { RemoteJwks, type RemoteJwksOptions } from './remote-jwks';
