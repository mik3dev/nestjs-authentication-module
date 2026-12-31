import { BadRequestException, Injectable, UnauthorizedException } from '@nestjs/common';
import { AuthenticationService, type Session } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { UsersRepository } from '../users/users.repository.js';

@Injectable()
export class AuthService {
  constructor(
    private readonly passwords: PasswordService,
    private readonly auth: AuthenticationService,
    private readonly users: UsersRepository,
  ) {}

  /** A policy failure and a duplicate email answer identically: nothing says which one it was. */
  async signup(email: string, password: string): Promise<{ id: string }> {
    const refuse = (): never => {
      throw new BadRequestException({ message: 'cannot sign up' });
    };
    if (!(await this.passwords.check(password)).ok) refuse();
    // Hash before create so a duplicate costs the same as a success.
    const created = await this.users.create({ email, passwordHash: await this.passwords.hash(password) });
    return created === 'duplicate' ? refuse() : { id: created.id };
  }

  async login(email: string, password: string): Promise<Session> {
    const user = await this.users.findByEmail(email);
    if (!user) {
      // Same argon2 cost as a real verify: timing does not reveal unknown accounts.
      await this.passwords.verifyDummy(password);
      throw new UnauthorizedException();
    }
    const result = await this.passwords.verifyAndRehash(user.passwordHash, password);
    if (!result.ok || user.banned) throw new UnauthorizedException();
    // Written only over the hash that was verified. If it is gone, the password was changed during
    // this login (or a parallel login upgraded it first): storing newHash would undo that change.
    if (
      result.newHash &&
      !(await this.users.updatePasswordHash(user.id, user.passwordHash, result.newHash))
    ) {
      throw new UnauthorizedException();
    }
    // An empty scope list is invalid for issueSession: omit it.
    const session = await this.auth.issueSession(user.id, {
      amr: ['pwd'],
      roles: user.roles,
      ...(user.scopes.length > 0 && { scope: user.scopes }),
    });
    // A ban can land between the check above and the issue.
    return this.unlessBanned(user.id, session);
  }

  /**
   * The library knows nothing of bans: a ban can race a refresh, or its `revokeAllSessions` can
   * have failed, and the refresh token still works.
   */
  async refresh(refreshToken: string): Promise<Session> {
    const session = await this.auth.refreshSession(refreshToken);
    // Our own token, signed a moment ago: read without verifying.
    const payload = Buffer.from(session.accessToken.split('.')[1]!, 'base64url').toString();
    const { sub } = JSON.parse(payload) as { sub: string };
    // The library's 401 body for a failed refresh, so a ban looks like any other one.
    return this.unlessBanned(sub, session, new UnauthorizedException('Unauthorized'));
  }

  /** Re-reads the user after issuing: missing or banned, the new session is taken back (401). */
  private async unlessBanned(userId: string, session: Session, refusal = new UnauthorizedException()): Promise<Session> {
    // Tried twice: after a refresh the old token is used up, so a lost connection here would log the
    // user out, and the client's retry with that token would look like theft.
    const current = await this.users.findById(userId).catch(() => this.users.findById(userId));
    if (current && !current.banned) return session;
    // Try both even if the first fails; a store error wins over the 401 (the session may be live).
    const revoked = await Promise.allSettled([
      this.auth.revokeSession(session.refreshToken),
      this.auth.revokeAccessToken({ sub: userId, jti: session.jti, exp: session.exp }),
    ]);
    const failed = revoked.find((r): r is PromiseRejectedResult => r.status === 'rejected');
    if (failed) throw failed.reason;
    throw refusal;
  }
}
