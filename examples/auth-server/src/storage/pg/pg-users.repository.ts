import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import type { NewUser, User } from '../../users/user.js';
import { normalizeEmail, UsersRepository } from '../../users/users.repository.js';

const COLUMNS = 'id, email, password_hash AS "passwordHash", roles, scopes, banned';
const UNIQUE_VIOLATION = '23505';

export class PgUsersRepository extends UsersRepository {
  constructor(private readonly pool: Pool) {
    super();
  }

  async findByEmail(email: string): Promise<User | undefined> {
    const { rows } = await this.pool.query<User>(`SELECT ${COLUMNS} FROM users WHERE email = $1`, [
      normalizeEmail(email),
    ]);
    return rows[0];
  }

  async findById(id: string): Promise<User | undefined> {
    const { rows } = await this.pool.query<User>(`SELECT ${COLUMNS} FROM users WHERE id = $1`, [id]);
    return rows[0];
  }

  async create(input: NewUser): Promise<User | 'duplicate'> {
    try {
      const { rows } = await this.pool.query<User>(
        `INSERT INTO users (id, email, password_hash, roles, scopes)
         VALUES ($1, $2, $3, $4, $5) RETURNING ${COLUMNS}`,
        [randomUUID(), normalizeEmail(input.email), input.passwordHash, input.roles ?? [], input.scopes ?? []],
      );
      return rows[0] as User;
    } catch (error) {
      if ((error as { code?: string }).code === UNIQUE_VIOLATION) return 'duplicate';
      throw error;
    }
  }

  async updatePasswordHash(id: string, verifiedHash: string, newHash: string): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      'UPDATE users SET password_hash = $3 WHERE id = $1 AND password_hash = $2',
      [id, verifiedHash, newHash],
    );
    return rowCount === 1;
  }

  async setBanned(id: string, banned: boolean): Promise<void> {
    await this.pool.query('UPDATE users SET banned = $2 WHERE id = $1', [id, banned]);
  }
}
