/** DI token for the validated issuer options. */
export const AUTH_MODULE_OPTIONS = 'AUTH_MODULE_OPTIONS';
/** DI token for the validated resource-server options. */
export const AUTH_CLIENT_OPTIONS = 'AUTH_CLIENT_OPTIONS';
/** DI token for the issuer's `KeyStore` (signing key + keys published in the JWKS). */
export const AUTH_KEY_STORE = 'AUTH_KEY_STORE';
/** DI token for the issuer's access-token verifier (`JwtAuthGuard`). */
export const ACCESS_TOKEN_VERIFIER = 'ACCESS_TOKEN_VERIFIER';
/** DI token for the issuer's `RefreshTokenStore`. */
export const AUTH_REFRESH_TOKEN_STORE = 'AUTH_REFRESH_TOKEN_STORE';
/** DI token for the issuer's clock (epoch ms). Internal: tests override it; not exported. */
export const AUTH_CLOCK = 'AUTH_CLOCK';
/** DI token for the issuer's `TokenRevocationStore` (`undefined` when not configured). */
export const AUTH_REVOCATION_STORE = 'AUTH_REVOCATION_STORE';
/** DI token for the resource server's access-token verifier (`JwtClientAuthGuard`). */
export const CLIENT_TOKEN_VERIFIER = 'CLIENT_TOKEN_VERIFIER';
/** DI token for the issuer guards' narrow config (extractors + validateUser only). */
export const ISSUER_GUARD_CONFIG = Symbol('ISSUER_GUARD_CONFIG');
/** DI token for the resource-server guards' narrow config (extractors + validateUser only). */
export const CLIENT_GUARD_CONFIG = Symbol('CLIENT_GUARD_CONFIG');
