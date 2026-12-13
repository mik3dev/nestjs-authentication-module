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
export type { IssueSessionOptions, Session } from './sessions/session';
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
  StaticKeyStore,
  TokenError,
  type ExpiresIn,
  type KeyInput,
  type KeyStore,
  type ManagedKey,
  type PublicJwk,
  type SigningAlgorithm,
} from '@mik3dev/auth-crypto';
