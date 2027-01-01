import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { Inject, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { signJwt, type KeyStore, type ManagedKey } from '@mik3dev/auth-crypto';
import { MAX_CLOCK_TOLERANCE_SEC } from './options.validation';
import type { AuthModuleOptions, JwtPayload } from './interfaces';
import type { TokenRevocationStore } from './sessions/token-revocation-store';
import { ACCESS_TOKEN_TYP } from './verification/claims';
import { loggedRecently } from './verification/token-verifier';
import { authEventEmitter, type AuthEvent } from './sessions/auth-events';
import { toSeconds } from './sessions/duration';
import type {
  ConsumeResult,
  RefreshTokenRecord,
  RefreshTokenStore,
  SessionData,
} from './sessions/refresh-token-store';
import {
  accessTokenClaims,
  assertStoredSession,
  assertSubject,
  hashRefreshToken,
  isClientMismatch,
  isRefreshTokenShape,
  newRefreshToken,
  presentedClient,
  toAccessTokenData,
  toSessionData,
  type AccessTokenData,
  type ClientCheckOptions,
  type IssueAccessTokenOptions,
  type IssuedAccessToken,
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

/** Written as !(>=) so a NaN deadline from a store fails closed. */
const isPastDeadline = ({ familyExpiresAt }: RefreshTokenRecord, now: number): boolean =>
  familyExpiresAt !== undefined && !(familyExpiresAt - now >= MIN_FAMILY_REMAINING_MS);

/** Whether two answers of a store for one token lead to the same successor. */
const isSameSession = (a: RefreshTokenRecord, b: RefreshTokenRecord): boolean =>
  a.familyId === b.familyId &&
  a.familyExpiresAt === b.familyExpiresAt &&
  isDeepStrictEqual(a.session, b.session);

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
  private lastMismatchLogAt = Number.NEGATIVE_INFINITY;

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
   * Issues one access token without a session: machine-to-machine access (`client_credentials`), or an
   * app with refresh turned off. Nothing is stored, no event is emitted and `sessionMaxAge` does not
   * apply. When `subject` is a client id, make sure that it can never equal a user id.
   */
  async issueAccessToken(
    subject: string,
    options: IssueAccessTokenOptions = {},
  ): Promise<IssuedAccessToken> {
    const now = this.clock();
    const data = toAccessTokenData(subject, options, now);
    const key = await this.keyStore.getActiveSigningKey();
    return this.signAccessToken(key, data, toSeconds(this.options.accessTokenExpiresIn), now);
  }

  /**
   * Consumes `refreshToken` and returns a new session in the same family. A replayed token
   * revokes the whole family. Every token failure is `UnauthorizedException('Unauthorized')`.
   *
   * A session issued with a `clientId` needs the same one here. A token presented by anyone else is not
   * used up and its session stays alive.
   *
   * The new refresh token is stored before the old one is used up. So when a store call fails before
   * that, the error is the store's and the client can retry with the token it has.
   */
  async refreshSession(refreshToken: unknown, options?: ClientCheckOptions): Promise<Session> {
    const clientId = presentedClient(options);
    if (!isRefreshTokenShape(refreshToken)) throw unauthorized();
    // Fetch the key first: a key-store outage must not burn the presented token.
    const key = await this.keyStore.getActiveSigningKey();
    const now = this.clock();
    const hash = hashRefreshToken(refreshToken);
    const found = await this.answerFor(clientId, 'find', hash, now);
    // The successor is saved before the token is used up: when either step fails, the client can retry
    // with the token it has. Until `consume` says `ok` nobody gets the successor.
    const early =
      found?.status === 'ok'
        ? { from: found.record, session: await this.issueSuccessor(key, found.record, now) }
        : undefined;
    // Only this answer decides.
    const result = found && (await this.answerFor(clientId, 'consume', hash, now));
    if (result === undefined) {
      this.logMismatch(now);
      throw unauthorized();
    }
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
    // Again from this answer when the store's `find` missed the token or told it differently: a `find`
    // without `familyExpiresAt` or `audience` must not change the session.
    const issued =
      early !== undefined && isSameSession(early.from, record)
        ? early.session
        : await this.issueSuccessor(key, record, now);
    const { familyId: sessionId, session } = record;
    this.emit({ type: 'session.refreshed', at: now, sessionId, subject: session.subject });
    return issued;
  }

  /**
   * Logout: revokes the token's family, also with a used token. Malformed or unknown tokens, and those
   * that expired without being used, are a silent no-op, and so is a token of another client when
   * `options` is given. Without `options`, whoever holds the token can end the session.
   */
  async revokeSession(refreshToken: unknown, options?: ClientCheckOptions): Promise<void> {
    const clientId = presentedClient(options);
    if (!isRefreshTokenShape(refreshToken)) return;
    const now = this.clock();
    const hash = hashRefreshToken(refreshToken);
    const result =
      options === undefined
        ? await this.refreshTokens.consume(hash, now)
        : (await this.answerFor(clientId, 'find', hash, now)) &&
          (await this.answerFor(clientId, 'consume', hash, now));
    if (result?.status !== 'ok' && result?.status !== 'reused') return;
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
   * What the store answers for a token, or `undefined` when it belongs to another client than the one
   * that presents it. Ask `find` first, to know before the token is used up, and `consume` after it:
   * its answer is compared again in case `find` missed the token.
   */
  private async answerFor(
    clientId: unknown,
    method: 'find' | 'consume',
    hash: string,
    now: number,
  ): Promise<ConsumeResult | undefined> {
    const result = await this.refreshTokens[method](hash, now);
    return isClientMismatch(result, clientId) ? undefined : result;
  }

  /**
   * The next session of a family. Stores only keep the family deadline; it is enforced here, before the
   * token is used up, or a client that retries would look like a replay.
   */
  private async issueSuccessor(
    key: ManagedKey,
    record: RefreshTokenRecord,
    now: number,
  ): Promise<Session> {
    if (isPastDeadline(record, now)) throw unauthorized();
    assertStoredSession(record.session);
    return this.issue(key, record.session, record.familyId, record.familyExpiresAt, now);
  }

  private logMismatch(now: number): void {
    if (loggedRecently(this.lastMismatchLogAt, now)) return;
    this.lastMismatchLogAt = now;
    this.logger.warn('Refresh refused: client mismatch');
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
    const issued = await this.signAccessToken(key, session, expiresIn, now);
    const refreshToken = newRefreshToken();
    await this.refreshTokens.save({
      tokenHash: hashRefreshToken(refreshToken),
      familyId,
      expiresAt,
      ...(familyExpiresAt === undefined ? {} : { familyExpiresAt }),
      session,
    });
    return {
      ...issued,
      sessionId: familyId,
      refreshToken,
      refreshExpiresIn: Math.floor((expiresAt - now) / 1000),
    };
  }

  /**
   * Header `typ: at+jwt`, a fresh uuid `jti`; the token and what is returned share one source.
   * `iat` comes from the same `now` (AUTH_CLOCK) as `expiresIn`, so a slow store cannot push
   * `exp` past the family deadline.
   */
  private async signAccessToken(
    key: ManagedKey,
    data: AccessTokenData,
    expiresIn: number,
    now: number,
  ): Promise<IssuedAccessToken> {
    const jti = randomUUID();
    const issuedAt = Math.floor(now / 1000);
    const accessToken = await signJwt(key, accessTokenClaims(data), {
      issuer: this.options.issuer,
      // Only null or undefined means the default: anything else a store gives back must not become it.
      audience: data.audience ?? this.options.audience,
      expiresIn,
      typ: ACCESS_TOKEN_TYP,
      jwtId: jti,
      issuedAt,
    });
    const issued = {
      accessToken,
      tokenType: 'Bearer',
      expiresIn,
      jti,
      exp: issuedAt + expiresIn,
    } as const;
    // `??`: a store may give null for no scope.
    const scope = data.scope ?? undefined;
    return scope === undefined ? issued : { ...issued, scope };
  }
}
