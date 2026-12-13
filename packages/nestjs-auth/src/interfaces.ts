import type { InjectionToken, ModuleMetadata, OptionalFactoryDependency } from '@nestjs/common';
import type { JwtSignOptions } from '@nestjs/jwt';

/** Token lifetime: seconds, or a timespan string such as "15m" or "7d". */
export type ExpiresIn = NonNullable<JwtSignOptions['expiresIn']>;

/**
 * Options for the issuer module (signs and validates tokens).
 * Validated at boot: see `assertAuthModuleOptions`.
 */
export interface AuthModuleOptions {
  /** RSA private key (PEM, >= 2048 bits) used to sign tokens. */
  privateKey: string;
  /** RSA public key (PEM) matching `privateKey`; published at `/.well-known/jwks.json`. */
  publicKey: string;
  /** Issuer (`iss` claim). Required, non-empty. */
  issuer: string;
  /** Audience (`aud` claim). Required, non-empty; use a unique value per service. */
  audience: string;
  /** Access token lifetime. */
  accessTokenExpiresIn: ExpiresIn;
  /** Refresh token lifetime. */
  refreshTokenExpiresIn: ExpiresIn;
}

/**
 * Options for the resource-server module (validates tokens only).
 * Validated at boot: see `assertAuthClientModuleOptions`.
 */
export interface AuthClientModuleOptions {
  /** RSA public key (PEM, >= 2048 bits). Alternative to `jwksUrl`. */
  publicKey?: string;
  /** JWKS endpoint URL (https). Alternative to `publicKey`. */
  jwksUrl?: string;
  /** Allow a non-https `jwksUrl`. Local development only. */
  allowInsecureJwksUrl?: boolean;
  /**
   * Accept tokens without a `token_use` claim (third-party issuers). Default
   * false: only `token_use: access` is accepted. Refresh tokens are always rejected.
   */
  allowMissingTokenUse?: boolean;
  /** Expected issuer (`iss` claim). Required, non-empty. */
  issuer: string;
  /** Expected audience (`aud` claim). Required, non-empty. */
  audience: string;
}

/* eslint-disable @typescript-eslint/no-explicit-any -- factory arguments are whatever `inject` resolves; same convention as Nest's own async options */

/** Async options for `AuthenticationModule.registerAsync`. */
export interface AuthModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  useFactory: (...args: any[]) => Promise<AuthModuleOptions> | AuthModuleOptions;
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
}

/** Async options for `AuthenticationClientModule.registerAsync`. */
export interface AuthClientModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  useFactory: (...args: any[]) => Promise<AuthClientModuleOptions> | AuthClientModuleOptions;
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
}

/* eslint-enable @typescript-eslint/no-explicit-any */

/**
 * Standard JWT payload interface with common claims
 */
export interface JwtPayload {
  /** Subject (typically user ID) */
  sub?: string;
  /** Issued at timestamp */
  iat?: number;
  /** Expiration timestamp */
  exp?: number;
  /** JWT ID */
  jti?: string;
  /** Issuer */
  iss?: string;
  /** Audience */
  aud?: string;
  /** Not before timestamp */
  nbf?: number;
  /** Additional custom claims can be added as needed */
  [key: string]: unknown;
}
