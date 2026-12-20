import type { NewUser, User } from './user.ts';

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

/** DI token; implementations normalize emails themselves. */
export abstract class UsersRepository {
  abstract findByEmail(email: string): Promise<User | undefined>;
  abstract findById(id: string): Promise<User | undefined>;
  abstract create(input: NewUser): Promise<User | 'duplicate'>;
  abstract updatePasswordHash(id: string, hash: string): Promise<void>;
  abstract setBanned(id: string, banned: boolean): Promise<void>;
}
