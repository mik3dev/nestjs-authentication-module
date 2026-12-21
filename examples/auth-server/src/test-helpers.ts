import type { INestApplication } from '@nestjs/common';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import request from 'supertest';
import { type AuthServerConfig, loadAuthServerConfig } from './config.js';
import { createApp } from './create-app.js';
import { generateDevSecrets } from './dev-secrets.js';
import { UsersRepository } from './users/users.repository.js';

export const PASSWORD = 'correct horse battery staple';
let counter = 0;

export type TestServer = {
  app: INestApplication;
  config: AuthServerConfig;
  http: ReturnType<typeof request>;
  users: UsersRepository;
  /** Creates a user straight in the repository (roles / scopes included) and logs in. */
  newUser: (extra?: { roles?: string[]; scopes?: string[] }) => Promise<{
    id: string;
    email: string;
    accessToken: string;
    refreshToken: string;
  }>;
};

export async function startServer(env: Record<string, string> = {}): Promise<TestServer> {
  const config = loadAuthServerConfig({ ...(await generateDevSecrets()), LOGIN_LIMIT: '1000', LOGIN_ACCOUNT_LIMIT: '1000', ROTATE_MIN_INTERVAL_SEC: '1', ...env });
  const app = await createApp(config, { logger: false });
  const http = request(app.getHttpServer());
  const users = app.get(UsersRepository);
  const passwords = app.get(PasswordService);
  const newUser: TestServer['newUser'] = async (extra = {}) => {
    const email = `user${++counter}@example.com`;
    const created = await users.create({ email, passwordHash: await passwords.hash(PASSWORD), ...extra });
    if (created === 'duplicate') throw new Error('unexpected duplicate');
    const res = await http.post('/auth/login').send({ email, password: PASSWORD });
    if (res.status !== 200) throw new Error(`login failed: ${res.status}`);
    return { id: created.id, email, ...res.body };
  };
  return { app, config, http, users, newUser };
}

export const bearer = (token: string): [string, string] => ['Authorization', `Bearer ${token}`];

/** Decodes a JWT header only (base64url JSON). */
export const jwtHeader = (token: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString('utf8'));
