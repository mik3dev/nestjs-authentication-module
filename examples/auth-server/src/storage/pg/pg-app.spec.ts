import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { loadAuthServerConfig } from '../../config.js';
import { createApp } from '../../create-app.js';
import { generateDevSecrets } from '../../dev-secrets.js';
import { bearer, startServer, type TestServer } from '../../test-helpers.js';
import { usePgTestDb } from './pg-test-db.js';

// The whole issuer on Postgres (users, rotating refresh tokens, revocation) in its own schema.
describe.skipIf(!process.env.DATABASE_URL)('auth-server on Postgres', () => {
  const { freshUrl } = usePgTestDb();
  let server: TestServer;
  beforeAll(async () => {
    server = await startServer({ DATABASE_URL: await freshUrl() });
  });
  afterAll(async () => {
    await server.app.close();
  });

  it('logs in, rotates a refresh token, detects reuse and revokes all sessions', async () => {
    const { http, newUser } = server;
    const user = await newUser();
    expect((await http.get('/me').set(...bearer(user.accessToken))).status).toBe(200);
    const next = await http.post('/auth/refresh').send({ refreshToken: user.refreshToken });
    expect(next.status).toBe(200);
    expect((await http.post('/auth/refresh').send({ refreshToken: user.refreshToken })).status).toBe(401);
    expect((await http.post('/auth/refresh').send({ refreshToken: next.body.refreshToken })).status).toBe(401);
    const again = await http.post('/auth/login').send({ email: user.email, password: 'correct horse battery staple' });
    expect((await http.post('/auth/logout-all').set(...bearer(again.body.accessToken))).status).toBeLessThan(300);
    expect((await http.get('/me').set(...bearer(again.body.accessToken))).status).toBe(401);
  });

  it('ends its pool when boot fails inside NestFactory.create (a sealed key that does not open)', async () => {
    const secrets = await generateDevSecrets();
    // The active kid's context does not match the next key's sealed value: KeysModule's factory throws.
    const env = { ...secrets, DATABASE_URL: await freshUrl(), SIGNING_KEY_ACTIVE_SEALED: secrets.SIGNING_KEY_NEXT_SEALED };
    const end = vi.spyOn(Pool.prototype, 'end');
    try {
      await expect(createApp(loadAuthServerConfig(env), { logger: false })).rejects.toThrow();
      expect(end).toHaveBeenCalledTimes(1);
    } finally {
      end.mockRestore();
    }
  });
});
