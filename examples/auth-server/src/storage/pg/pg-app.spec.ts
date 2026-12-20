import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bearer, startServer, type TestServer } from '../../test-helpers.js';

// The whole issuer on Postgres (users, rotating refresh tokens, revocation) in its own schema.
describe.skipIf(!process.env.DATABASE_URL)('auth-server on Postgres', () => {
  let server: TestServer;
  beforeAll(async () => {
    const schema = `t_${Math.random().toString(16).slice(2, 10)}`;
    const url = new URL(process.env.DATABASE_URL as string);
    url.searchParams.set('options', `-c search_path=${schema}`);
    const { Pool } = await import('pg');
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    await admin.query(`CREATE SCHEMA "${schema}"`);
    await admin.end();
    server = await startServer({ DATABASE_URL: url.toString() });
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
});
