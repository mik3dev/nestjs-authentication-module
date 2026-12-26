import type { Logger } from '@nestjs/common';
import { KEY_RESOLUTION_LOG_INTERVAL_MS } from '../verification/token-verifier';

/** Fields of every event about one session. */
interface SessionEvent {
  /** When it happened, epoch ms. */
  at: number;
  /**
   * Id of the session: the same from login to logout, across refreshes. It identifies the session
   * and grants nothing.
   */
  sessionId: string;
}

/**
 * What the issuer reports to `onAuthEvent`. Events never carry tokens, token hashes, custom claims
 * or keys. New types may appear in a minor version: give a `switch` over `type` a `default`.
 */
export type AuthEvent =
  /** `issueSession` created a session. */
  | (SessionEvent & {
      /** Event name. */
      type: 'session.issued';
      /** The `sub` of the session. */
      subject: string;
      /** Authentication methods of the login (RFC 8176). */
      amr: string[];
    })
  /** `refreshSession` rotated the refresh token. */
  | (SessionEvent & {
      /** Event name. */
      type: 'session.refreshed';
      /** The `sub` of the session. */
      subject: string;
    })
  /** `revokeSession` ended a session. */
  | (SessionEvent & {
      /** Event name. */
      type: 'session.revoked';
      /** The `sub` of the session, when the store returns it. */
      subject?: string;
    })
  /**
   * `refreshSession` got an already used token, a sign of theft (or of a client that does not
   * serialize its refreshes). The service then revokes the session, with no separate
   * `session.revoked`. A logout with a used token is a `session.revoked`, not this.
   */
  | (SessionEvent & {
      /** Event name. */
      type: 'refresh.reused';
      /** The `sub` of the session, when the store returns it. */
      subject?: string;
    })
  /** `revokeAllSessions` ran, whether or not the subject had sessions. */
  | {
      /** Event name. */
      type: 'session.all_revoked';
      /** When it happened, epoch ms. */
      at: number;
      /** The subject whose sessions were revoked. */
      subject: string;
    }
  /** `revokeAccessToken` denied one access token. */
  | {
      /** Event name. */
      type: 'access_token.revoked';
      /** When it happened, epoch ms. */
      at: number;
      /** The `jti` of the revoked token. */
      jti: string;
      /** The `sub` of the revoked token, when the payload has it. */
      subject?: string;
    };

/** Receives the issuer's events; see `onAuthEvent`. */
export type AuthEventListener = (event: AuthEvent) => void | Promise<void>;

/**
 * Calls the listener without waiting for it. A listener that throws or rejects never reaches the
 * caller: it is one fixed warn per window, without the error (it could describe the event).
 */
export function authEventEmitter(
  listener: AuthEventListener | undefined,
  logger: Logger,
  clock: () => number,
): (event: AuthEvent) => void {
  if (listener === undefined) return () => undefined;
  let lastWarnAt = Number.NEGATIVE_INFINITY;
  const deliver = async (event: AuthEvent): Promise<void> => {
    try {
      await listener(event);
    } catch {
      const now = clock();
      if (now - lastWarnAt < KEY_RESOLUTION_LOG_INTERVAL_MS) return;
      lastWarnAt = now;
      logger.warn('Auth event listener failed');
    }
  };
  // The last catch is for a logger that throws: nothing is left to report it to.
  return event => void deliver(event).catch(() => undefined);
}
