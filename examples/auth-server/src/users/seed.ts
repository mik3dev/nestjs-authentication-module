import { Logger } from '@nestjs/common';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { normalizeEmail, type UsersRepository } from './users.repository.js';

type Env = Readonly<Record<string, string | undefined>>;

// Constant message: it never echoes the email or the password.
const invalid = (): never => {
  throw new Error('invalid admin seed');
};

/**
 * Creates the demo admin from ADMIN_EMAIL + ADMIN_PASSWORD. Neither set: no-op; only one, a bad
 * email or a password the policy refuses: boot fails. An existing account is left untouched.
 */
export async function seedAdmin(env: Env, users: UsersRepository, passwords: PasswordService): Promise<void> {
  const { ADMIN_EMAIL: rawEmail, ADMIN_PASSWORD: password } = env;
  if (rawEmail === undefined && password === undefined) return;
  if (rawEmail === undefined || password === undefined) return invalid();
  const email = normalizeEmail(rawEmail);
  if (!/^[^@\s]+@[^@\s]+$/.test(email) || email.length > 254) return invalid();
  if (!(await passwords.check(password)).ok) return invalid();
  const existing = await users.findByEmail(email);
  if (existing) {
    // Constant message: no email or role values.
    if (!existing.roles.includes('admin')) new Logger('seedAdmin').warn('ADMIN_EMAIL exists without admin role; not changed');
    return;
  }
  await users.create({
    email,
    passwordHash: await passwords.hash(password),
    roles: ['admin'],
    scopes: ['reports:read'],
  });
}
