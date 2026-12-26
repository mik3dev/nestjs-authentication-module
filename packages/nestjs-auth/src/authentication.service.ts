import { randomUUID } from 'node:crypto';
import { Inject, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { signJwt, type KeyStore, type ManagedKey } from '@mik3dev/auth-crypto';
import { MAX_CLOCK_TOLERANCE_SEC } from './options.validation';
import type { AuthModuleOptions, JwtPayload } from './interfaces';
import type { TokenRevocationStore } from './sessions/token-revocation-store';
import { ACCESS_TOKEN_TYP } from './verification/claims';
import { authEventEmitter, type AuthEvent } from './sessions/auth-events';
import { toSeconds } from './sessions/duration';
import type { RefreshTokenStore, SessionData } from './sessions/refresh-token-store';
import {
  accessTokenClaims,
  assertSubject,
  hashRefreshToken,
  isRefreshTokenShape,
  newRefreshToken,
  toSessionData,
  type IssueSessionOptions,
  type Session,
} from './sessions/session';
import {
  AUTH_CLOCK,
  AUTH_KEY_STORE,
  AUTH_MODULE_OPTIONS,
  AUTH_REFRESH_TOKEN_STORE,
  AUTH_REVOCATION_STORE,
} from './tokens';

/** A family with less than this left cannot issue: a 0 s lifetime would be meaningless. */
const MIN_FAMILY_REMAINING_MS = 1000;

/** Every refresh failure looks the same, so the endpoint is not an oracle. */
const unauthorized = () => new UnauthorizedException('Unauthorized');

/** Event field for a subject that comes from a custom store or the caller: only ever a string. */
const subjectField = (subject: unknown): { subject?: string } =>
  typeof subject === 'string' ? { subject } : {};

/**
 * Issues sessions: a short-lived access token (signed by the key store's active key) plus an
 * opaque, single-use refresh token that rotates on every refresh. Store and key-store errors
 * propagate unchanged; only token failures are 401.
 */
@Injectable()
export class AuthenticationService {
  private readonly logger = new Logger(AuthenticationService.name);
  private readonly emit: (event: AuthEvent) => void;

  constructor(
    @Inject(AUTH_KEY_STORE) private readonly keyStore: KeyStore,
    @Inject(AUTH_MODULE_OPTIONS) private readonly options: AuthModuleOptions,
    @Inject(AUTH_REFRESH_TOKEN_STORE) private readonly refreshTokens: RefreshTokenStore,
    @Inject(AUTH_CLOCK) private readonly clock: () => number,
    @Inject(AUTH_REVOCATION_STORE) private readonly revocation?: TokenRevocationStore,
  ) {
    this.emit = authEventEmitter(options.onAuthEvent, this.logger, clock);
  }

  /** Starts a session (one refresh family) after the app has authenticated `subject`. */
  async issueSession(subject: string, options: IssueSessionOptions): Promise<Session> {
    const now = this.clock();
    const session = toSessionData(subject, options, now);
    const key = await this.keyStore.getActiveSigningKey();
    const maxAge = this.options.sessionMaxAge;
    const familyExpiresAt = maxAge === undefined ? undefined : now + toSeconds(maxAge) * 1000;
    const sessionId = randomUUID();
    const issued = await this.issue(key, session, sessionId, familyExpiresAt, now);
    const amr = [...session.amr];
    this.emit({ type: 'session.issued', at: now, sessionId, subject, amr });
    return issued;
  }

  /**
   * Consumes `refreshToken` and returns a new session in the same family. A replayed token
   * revokes the whole family. Every token failure is `UnauthorizedException('Unauthorized')`.
   */
  async refreshSession(refreshToken: unknown): Promise<Session> {
    if (!isRefreshTokenShape(refreshToken)) throw unauthorized();
    // Fetch the key first: a key-store outage must not burn the presented token.
    const key = await this.keyStore.getActiveSigningKey();
    const now = this.clock();
    const result = await this.refreshTokens.consume(hashRefreshToken(refreshToken), now);
    if (result.status === 'reused') {
      // Before the revoke: a store outage must not hide the detection.
      const { familyId: sessionId, subject } = result;
      this.emit({ type: 'refresh.reused', at: now, sessionId, ...subjectField(subject) });
      await this.refreshTokens.revokeFamily(result.familyId);
      this.logger.warn('Refresh token reuse detected');
      throw unauthorized();
    }
    if (result.status !== 'ok') throw unauthorized();
    const { record } = result;
    // Stores only keep the family deadline; it is enforced here (the token is already burned).
    // Written as !(>=) so a NaN deadline from a store fails closed.
    if (
      record.familyExpiresAt !== undefined &&
      !(record.familyExpiresAt - now >= MIN_FAMILY_REMAINING_MS)
    ) {
      throw unauthorized();
    }
    const { familyId: sessionId, session } = record;
    const issued = await this.issue(key, session, sessionId, record.familyExpiresAt, now);
    this.emit({ type: 'session.refreshed', at: now, sessionId, subject: session.subject });
    return issued;
  }

  /** Logout: revokes the token's family. Malformed, unknown or expired tokens are a silent no-op. */
  async revokeSession(refreshToken: unknown): Promise<void> {
    if (!isRefreshTokenShape(refreshToken)) return;
    const now = this.clock();
    const result = await this.refreshTokens.consume(hashRefreshToken(refreshToken), now);
    if (result.status !== 'ok' && result.status !== 'reused') return;
    const sessionId = result.status === 'ok' ? result.record.familyId : result.familyId;
    await this.refreshTokens.revokeFamily(sessionId);
    // `session?.`: a custom store may return a record without it, which logout never needed.
    const subject = result.status === 'ok' ? result.record.session?.subject : result.subject;
    this.emit({ type: 'session.revoked', at: now, sessionId, ...subjectField(subject) });
  }

  /** Revokes every current session of `subject` (e.g. after a password change). */
  async revokeAllSessions(subject: string): Promise<void> {
    assertSubject(subject);
    await this.refreshTokens.revokeSubject(subject);
    this.emit({ type: 'session.all_revoked', at: this.clock(), subject });
  }

  /**
   * Revokes one access token (pass `request.user`, or its `jti` and `exp`) until its `exp` plus the
   * maximum clock tolerance. Needs `revocationStore`.
   * Refresh tokens are unaffected: end the session with `revokeSession` as well.
   */
  async revokeAccessToken(payload: Partial<JwtPayload>): Promise<void> {
    if (this.revocation === undefined) throw new Error('revocationStore is not configured');
    if (typeof payload.jti !== 'string' || payload.jti === '' || !Number.isFinite(payload.exp)) {
      throw new Error('payload must have jti and exp');
    }
    // Guards accept a token until exp + clock tolerance (max 300 s, set per module): keep it denied that long.
    const { jti, sub } = payload;
    await this.revocation.revoke(jti, ((payload.exp as number) + MAX_CLOCK_TOLERANCE_SEC) * 1000);
    this.emit({ type: 'access_token.revoked', at: this.clock(), jti, ...subjectField(sub) });
  }

  /**
   * Signs the access token, then saves the new refresh token before returning it. Both
   * lifetimes are capped by the family deadline, which callers keep at least 1 s away.
   */
  private async issue(
    key: ManagedKey,
    session: SessionData,
    familyId: string,
    familyExpiresAt: number | undefined,
    now: number,
  ): Promise<Session> {
    const refreshTtlMs = toSeconds(this.options.refreshTokenExpiresIn) * 1000;
    const expiresAt = Math.min(now + refreshTtlMs, familyExpiresAt ?? Number.POSITIVE_INFINITY);
    const accessTtlSec = toSeconds(this.options.accessTokenExpiresIn);
    const expiresIn =
      familyExpiresAt === undefined
        ? accessTtlSec
        : Math.min(accessTtlSec, Math.floor((familyExpiresAt - now) / 1000));
    const accessToken = await this.signAccessToken(key, session, expiresIn, now);
    const refreshToken = newRefreshToken();
    await this.refreshTokens.save({
      tokenHash: hashRefreshToken(refreshToken),
      familyId,
      expiresAt,
      ...(familyExpiresAt === undefined ? {} : { familyExpiresAt }),
      session,
    });
    return {
      accessToken,
      refreshToken,
      tokenType: 'Bearer',
      expiresIn,
      refreshExpiresIn: Math.floor((expiresAt - now) / 1000),
    };
  }

  /**
   * Header `typ: at+jwt`, a fresh uuid `jti`; `exp` and `Session.expiresIn` share one source.
   * `iat` comes from the same `now` (AUTH_CLOCK) as `expiresIn`, so a slow store cannot push
   * `exp` past the family deadline.
   */
  private signAccessToken(
    key: ManagedKey,
    session: SessionData,
    expiresIn: number,
    now: number,
  ): Promise<string> {
    return signJwt(key, accessTokenClaims(session), {
      issuer: this.options.issuer,
      audience: this.options.audience,
      expiresIn,
      typ: ACCESS_TOKEN_TYP,
      jwtId: randomUUID(),
      issuedAt: Math.floor(now / 1000),
    });
  }
}
