import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bearer, startServer, type TestServer } from '../test-helpers.js';

describe('demo routes', () => {
  let s: TestServer;
  beforeAll(async () => {
    s = await startServer();
  });
  afterAll(async () => {
    await s.app.close();
  });

  it('GET /demo/admin: @Roles("admin") (non-admin 403, admin 200, no token 401)', async () => {
    const plain = await s.newUser();
    const admin = await s.newUser({ roles: ['admin'] });
    expect((await s.http.get('/demo/admin')).status).toBe(401);
    expect((await s.http.get('/demo/admin').set(...bearer(plain.accessToken))).status).toBe(403);
    expect((await s.http.get('/demo/admin').set(...bearer(admin.accessToken))).status).toBe(200);
  });

  it('GET /demo/reports: @Scopes("reports:read")', async () => {
    const without = await s.newUser();
    const withScope = await s.newUser({ scopes: ['reports:read'] });
    expect((await s.http.get('/demo/reports').set(...bearer(without.accessToken))).status).toBe(403);
    expect((await s.http.get('/demo/reports').set(...bearer(withScope.accessToken))).status).toBe(200);
  });

  it('GET /demo/step-up: @RequireAmr("otp") refuses a password-only login', async () => {
    const user = await s.newUser({ roles: ['admin'], scopes: ['reports:read'] });
    expect((await s.http.get('/demo/step-up').set(...bearer(user.accessToken))).status).toBe(403);
  });

  it('GET /demo/public: @Public() needs no token', async () => {
    expect((await s.http.get('/demo/public')).status).toBe(200);
  });
});
