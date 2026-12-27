import { randomUUID } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import type { NewUser, User } from './user.js';
import { normalizeEmail, UsersRepository } from './users.repository.js';

const copy = (user: User): User => ({ ...user, roles: [...user.roles], scopes: [...user.scopes] });

@Injectable()
export class MemoryUsersRepository extends UsersRepository {
  private readonly byId = new Map<string, User>();
  private readonly idByEmail = new Map<string, string>();

  async findByEmail(email: string): Promise<User | undefined> {
    const id = this.idByEmail.get(normalizeEmail(email));
    return id === undefined ? undefined : this.findById(id);
  }

  async findById(id: string): Promise<User | undefined> {
    const user = this.byId.get(id);
    return user && copy(user);
  }

  async create(input: NewUser): Promise<User | 'duplicate'> {
    const email = normalizeEmail(input.email);
    if (this.idByEmail.has(email)) return 'duplicate';
    const user: User = {
      id: randomUUID(),
      email,
      passwordHash: input.passwordHash,
      roles: [...(input.roles ?? [])],
      scopes: [...(input.scopes ?? [])],
      banned: false,
    };
    this.byId.set(user.id, user);
    this.idByEmail.set(email, user.id);
    return copy(user);
  }

  async updatePasswordHash(id: string, verifiedHash: string, newHash: string): Promise<boolean> {
    const user = this.byId.get(id);
    if (user?.passwordHash !== verifiedHash) return false;
    user.passwordHash = newHash;
    return true;
  }

  async setBanned(id: string, banned: boolean): Promise<void> {
    const user = this.byId.get(id);
    if (user) user.banned = banned;
  }
}
