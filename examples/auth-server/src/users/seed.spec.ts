import { Logger } from '@nestjs/common';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { createApp } from '../create-app.js';
import { loadAuthServerConfig } from '../config.js';
import { generateDevSecrets } from '../dev-secrets.js';
import { startServer, type TestServer } from '../test-helpers.js';
import { seedAdmin } from './seed.js';
import { UsersRepository } from './users.repository.js';

const ADMIN_PASSWORD = 'an admin passphrase for tests';

describe('seedAdmin', () => {
  let s: TestServer;
  let passwords: PasswordService;
  beforeAll(async () => {
    s = await startServer();
    passwords = s.app.get(PasswordService);
  });
  afterAll(async () => {
    await s.app.close();
  });

  it('is a no-op without ADMIN_EMAIL and ADMIN_PASSWORD', async () => {
    await seedAdmin({}, s.users, passwords);
    expect(await s.users.findByEmail('admin@example.com')).toBeUndefined();
  });

  it('creates the admin (roles admin, scope reports:read) once; the password works', async () => {
    const env = { ADMIN_EMAIL: 'Admin@Example.com', ADMIN_PASSWORD };
    await seedAdmin(env, s.users, passwords);
    await seedAdmin(env, s.users, passwords);
    const admin = await s.users.findByEmail('admin@example.com');
    expect(admin).toMatchObject({ roles: ['admin'], scopes: ['reports:read'], banned: false });
    const login = await s.http.post('/auth/login').send({ email: 'admin@example.com', password: ADMIN_PASSWORD });
    expect(login.status).toBe(200);
  });

  it('warns (constant message, no values) and changes nothing when the email is a non-admin account', async () => {
    const created = await s.users.create({ email: 'plain@example.com', passwordHash: 'x' });
    expect(created).not.toBe('duplicate');
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    await seedAdmin({ ADMIN_EMAIL: 'plain@example.com', ADMIN_PASSWORD }, s.users, passwords);
    expect(warn).toHaveBeenCalledWith('ADMIN_EMAIL exists without admin role; not changed');
    warn.mockRestore();
    expect((await s.users.findByEmail('plain@example.com'))?.roles).toEqual([]);
  });

  it.each([
    { ADMIN_EMAIL: 'a@example.com' },
    { ADMIN_PASSWORD },
    { ADMIN_EMAIL: 'not-an-email', ADMIN_PASSWORD },
    { ADMIN_EMAIL: 'b@example.com', ADMIN_PASSWORD: 'short' },
  ])('fails with a constant error that does not echo values: %j', async (env) => {
    const err = await seedAdmin(env, s.users, passwords).catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe('invalid admin seed');
  });

  it('createApp({ env }) seeds at boot and rejects (closing the app) on a half-set pair', async () => {
    const config = loadAuthServerConfig({ ...(await generateDevSecrets()), LOGIN_LIMIT: '1000' });
    const app = await createApp(config, { logger: false, env: { ADMIN_EMAIL: 'boot@example.com', ADMIN_PASSWORD } });
    try {
      expect((await app.get(UsersRepository).findByEmail('boot@example.com'))?.roles).toEqual(['admin']);
    } finally {
      await app.close();
    }
    await expect(
      createApp(config, { logger: false, env: { ADMIN_EMAIL: 'boot@example.com' } }),
    ).rejects.toThrow('invalid admin seed');
  });
});
