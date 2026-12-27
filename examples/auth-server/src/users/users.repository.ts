import type { NewUser, User } from './user.js';

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

/** DI token; implementations normalize emails themselves. */
export abstract class UsersRepository {
  abstract findByEmail(email: string): Promise<User | undefined>;
  abstract findById(id: string): Promise<User | undefined>;
  abstract create(input: NewUser): Promise<User | 'duplicate'>;
  /**
   * Stores `newHash` only if the stored hash is still `verifiedHash`, in one atomic step; false when
   * nothing was written (the password changed meanwhile, or there is no such user).
   */
  abstract updatePasswordHash(id: string, verifiedHash: string, newHash: string): Promise<boolean>;
  abstract setBanned(id: string, banned: boolean): Promise<void>;
}
