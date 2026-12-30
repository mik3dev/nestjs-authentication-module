import type {
  ExecutionContext,
  InjectionToken,
  ModuleMetadata,
  OptionalFactoryDependency,
} from '@nestjs/common';
import type { ExpiresIn, KeyInput, KeyStore, SigningAlgorithm } from '@mik3dev/auth-crypto';
import type { TokenExtractor } from './verification/extractors';
import type { RefreshTokenStore } from './sessions/refresh-token-store';
import type { TokenRevocationStore } from './sessions/token-revocation-store';
import type { AuthEventListener } from './sessions/auth-events';

/**
 * Options for the issuer module (signs and validates tokens).
 * Shape validated at registration (`assertAuthModuleOptions`); keys are imported at boot.
 */
export interface AuthModuleOptions {
  /**
   * Static keys (PEM or JWK JSON). At least one must be `active`, at most one per algorithm, with a
   * `privateKey`; the first active key signs access tokens.
   * `next` / `retiring` keys are published and accepted. Exactly one of `keys` / `keyStore`.
   */
  keys?: KeyInput[];
  /** A key store (for example `MemoryKeyStore`, or a KMS adapter). Exactly one of `keys` / `keyStore`. */
  keyStore?: KeyStore;
  /** Issuer (`iss` claim). Required, non-empty. */
  issuer: string;
  /** Audience (`aud` claim). Required, non-empty; use a unique value per service. */
  audience: string;
  /** Access token lifetime: whole seconds, or a timespan such as "15m". */
  accessTokenExpiresIn: ExpiresIn;
  /**
   * Refresh token lifetime: whole seconds, or a timespan such as "7d". Sliding: each rotation
   * issues a successor that lives this long, capped by `sessionMaxAge`.
   */
  refreshTokenExpiresIn: ExpiresIn;
  /**
   * Absolute cap on a session (refresh family) from `issueSession`, across rotations: whole
   * seconds or a timespan such as "30d". Default: no cap. It also caps the access token
   * lifetime (`exp` never passes the session deadline), and a refresh with less than 1 s left
   * to the deadline is 401. Set it: the store keeps one used token per refresh until the session
   * ends, so a session without a cap that is always in use grows without limit.
   */
  sessionMaxAge?: ExpiresIn;
  /**
   * Where refresh tokens (their SHA-256 hashes) and session data are kept. Default: an
   * in-memory store, which is per process and lost on restart (a warning is logged at boot).
   */
  refreshTokenStore?: RefreshTokenStore;
  /**
   * Optional denylist of revoked access tokens, checked by `jti` on every request. Without it,
   * an access token stays valid until `exp`. Use a shared store in clustered deployments.
   */
  revocationStore?: TokenRevocationStore;
  /**
   * Called when a session is issued, refreshed or revoked, when `refreshSession` gets a used
   * token, and when an access token is revoked. It is not awaited and cannot fail the call: an
   * error is logged as `Auth event listener failed`. It is called without a `this`, in the async
   * context of the caller, so an `AsyncLocalStorage` gives it the request.
   */
  onAuthEvent?: AuthEventListener;
  /**
   * Serve `GET /.well-known/jwks.json`. Default true. With `false` the route does not exist:
   * publish `toPublicJwks(await keyStore.getVerificationKeys())` yourself if any resource server
   * uses a `jwksUrl`. With `registerAsync`, set it next to `useFactory`.
   */
  jwksRoute?: boolean;
  /** Clock skew allowed when validating `exp` / `nbf`, in seconds. Default 0, max 300. */
  clockToleranceSec?: number;
  /** Register the default-on global guard (`@Public()` opts routes out). Default true. */
  globalGuard?: boolean;
  /** Where tokens are read from, first match wins. Default: Bearer header (http), handshake (socket.io). */
  extractors?: TokenExtractor[];
  /**
   * Maps the verified payload to `request.user`: an object becomes the user, `true` keeps the
   * payload, a falsy value is 401. It receives a frozen deep copy; authorization decorators
   * still read the verified payload.
   */
  validateUser?: ValidateUser;
}

/** Result of `validateUser`: an object (the user), `true` (keep the payload), or a falsy value (401). */
export type ValidateUserResult = object | boolean | null | undefined;

/** Maps the verified payload (a frozen copy) to the user; see `validateUser`. */
export type ValidateUser = (
  payload: JwtPayload,
  context: ExecutionContext,
) => ValidateUserResult | Promise<ValidateUserResult>;

/**
 * Options for the resource-server module (validates tokens only).
 * Shape validated at registration (`assertAuthClientModuleOptions`); keys are imported at boot.
 */
export interface AuthClientModuleOptions {
  /**
   * Public keys (PEM or JWK JSON) of the issuer. Exactly one of `keys` / `jwksUrl`.
   * For a third-party issuer, set each key's `kid` to the provider's kid.
   */
  keys?: KeyInput[];
  /** JWKS endpoint URL (https). Tokens must carry a `kid`. Exactly one of `keys` / `jwksUrl`. */
  jwksUrl?: string;
  /** Allow a non-https `jwksUrl`. Local development only. */
  allowInsecureJwksUrl?: boolean;
  /** Accepted algorithms. Default: every allow-listed algorithm. Non-empty subset of `SIGNING_ALGORITHMS`. */
  algorithms?: SigningAlgorithm[];
  /**
   * Also accept generic JWTs from third-party issuers: header `typ` `JWT` or missing, and
   * `iat` / `jti` optional (still type-checked when present). Default false: only
   * `typ: at+jwt` with `sub`, `exp`, `iat` and `jti` is accepted. Any other `typ`
   * (such as `refresh+jwt`) is always rejected. In generic mode a `token_use` claim, when
   * present, must be `'access'` (so `'id'`, `'refresh'` or a non-string value is rejected).
   */
  allowGenericTyp?: boolean;
  /** Expected issuer (`iss` claim). Required, non-empty. */
  issuer: string;
  /** Expected audience (`aud` claim). Required, non-empty. */
  audience: string;
  /** Clock skew allowed when validating `exp` / `nbf`, in seconds. Default 0, max 300. */
  clockToleranceSec?: number;
  /** Register the default-on global guard (`@Public()` opts routes out). Default true. */
  globalGuard?: boolean;
  /** Where tokens are read from, first match wins. Default: Bearer header (http), handshake (socket.io). */
  extractors?: TokenExtractor[];
  /**
   * Maps the verified payload to `request.user`: an object becomes the user, `true` keeps the
   * payload, a falsy value is 401. It receives a frozen deep copy; authorization decorators
   * still read the verified payload.
   */
  validateUser?: ValidateUser;
  /**
   * Optional denylist of revoked access tokens, checked by `jti`. Tokens without a `jti`
   * (generic mode only) skip the check. Must see revocations made by the issuer.
   */
  revocationStore?: TokenRevocationStore;
}

/* eslint-disable @typescript-eslint/no-explicit-any -- factory arguments are whatever `inject` resolves; same convention as Nest's own async options */

/** Async options for `AuthenticationModule.registerAsync`. */
export interface AuthModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  /**
   * Serve `GET /.well-known/jwks.json`. Default true. Static, because Nest registers controllers
   * before the factory runs: a factory that returns `jwksRoute` fails boot.
   */
  jwksRoute?: boolean;
  /** Factory that builds the options; it runs once at boot, with the `inject` providers as arguments. */
  useFactory: (...args: any[]) => Promise<AuthModuleOptions> | AuthModuleOptions;
  /** Providers passed to `useFactory`. */
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
}

/** Async options for `AuthenticationClientModule.registerAsync`. */
export interface AuthClientModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  /** Factory that builds the options; it runs once at boot, with the `inject` providers as arguments. */
  useFactory: (...args: any[]) => Promise<AuthClientModuleOptions> | AuthClientModuleOptions;
  /** Providers passed to `useFactory`. */
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
}

/* eslint-enable @typescript-eslint/no-explicit-any */

/**
 * Claims of a verified access token. Every accepted token has `sub` and `exp`; the issuer module
 * also sets `iat` and `jti`, which a third-party token (`allowGenericTyp`) may lack.
 */
export interface JwtPayload {
  /** Subject (typically user ID), never empty */
  sub: string;
  /** Issued at timestamp */
  iat?: number;
  /** Expiration timestamp */
  exp: number;
  /** JWT ID */
  jti?: string;
  /** Issuer */
  iss?: string;
  /** Audience: one value or a list (RFC 7519 §4.1.3) */
  aud?: string | string[];
  /** Not before timestamp */
  nbf?: number;
  /** Authentication methods references (RFC 8176) */
  amr?: string[];
  /** Time of the user's authentication (seconds since epoch) */
  auth_time?: number;
  /** Space-delimited OAuth scopes */
  scope?: string;
  /** Roles of the subject */
  roles?: string[];
  /** The client the token was issued to (RFC 9068) */
  client_id?: string;
  /** The login the token belongs to, shared by the apps of a single sign-on */
  sid?: string;
  /** Additional custom claims can be added as needed */
  [key: string]: unknown;
}
