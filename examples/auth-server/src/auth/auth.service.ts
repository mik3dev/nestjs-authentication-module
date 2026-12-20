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
    if (result.newHash) await this.users.updatePasswordHash(user.id, result.newHash);
    // An empty scope list is invalid for issueSession: omit it.
    return this.auth.issueSession(user.id, {
      amr: ['pwd'],
      roles: user.roles,
      ...(user.scopes.length > 0 && { scope: user.scopes }),
    });
  }
}
