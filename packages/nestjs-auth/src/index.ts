/**
 * JWT authentication for NestJS 11 and 12: the issuer and resource-server modules, guards, decorators and JWKS endpoint.
 *
 * @module @mik3dev/nestjs-auth
 */
export * from './interfaces';
export * from './guards';
export * from './decorators';
export {
  fromBearerHeader,
  fromCookie,
  fromSocketIoHandshake,
  type CookieExtractor,
  type CookieExtractorOptions,
  type TokenExtractor,
} from './verification/extractors';
export * from './authentication.module';
export * from './authentication-client.module';
export * from './authentication.service';
export * from './jwks.controller';
export type {
  ClientCheckOptions,
  IssueAccessTokenOptions,
  IssuedAccessToken,
  IssueSessionOptions,
  Session,
} from './sessions/session';
export type { AuthEvent, AuthEventListener } from './sessions/auth-events';
export {
  MemoryRefreshTokenStore,
  type ConsumeResult,
  type RefreshTokenRecord,
  type RefreshTokenStore,
  type SessionData,
} from './sessions/refresh-token-store';
export {
  MemoryTokenRevocationStore,
  type TokenRevocationStore,
} from './sessions/token-revocation-store';
export {
  importKey,
  KeyError,
  MemoryKeyStore,
  SIGNING_ALGORITHMS,
  signJwt,
  StaticKeyStore,
  TokenError,
  toPublicJwks,
  type ExpiresIn,
  type KeyInput,
  type KeyStore,
  type ManagedKey,
  type PublicJwk,
  type SigningAlgorithm,
  type SignOptions,
} from '@mik3dev/auth-crypto';
