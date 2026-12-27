import { BadRequestException, Injectable, UnauthorizedException } from '@nestjs/common';
import { AuthenticationService, type JwtPayload, type Session } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { UsersRepository } from '../users/users.repository.js';

/** Reads the claims of a token this app just signed (no verification needed: it is ours). */
const claimsOf = (token: string): JwtPayload =>
  JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString('utf8')) as JwtPayload;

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
    // A ban can land between the check above and the issue: re-read, and take the session back.
    const current = await this.users.findById(user.id);
    if (current && !current.banned) return session;
    // Try both even if the first fails; a store error wins over the 401 (the session may be live).
    const revoked = await Promise.allSettled([
      this.auth.revokeSession(session.refreshToken),
      this.auth.revokeAccessToken(claimsOf(session.accessToken)),
    ]);
    const failed = revoked.find((r): r is PromiseRejectedResult => r.status === 'rejected');
    if (failed) throw failed.reason;
    throw new UnauthorizedException();
  }
}
