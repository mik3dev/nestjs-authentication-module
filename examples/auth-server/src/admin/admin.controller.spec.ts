import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bearer, jwtHeader, startServer, type TestServer } from '../test-helpers.js';

describe('admin routes', () => {
  let s: TestServer;
  beforeAll(async () => {
    s = await startServer();
  });
  afterAll(async () => {
    await s.app.close();
  });

  describe('POST /admin/users/:id/ban', () => {
    it('is admin only', async () => {
      const plain = await s.newUser();
      const target = await s.newUser();
      const res = await s.http.post(`/admin/users/${target.id}/ban`).set(...bearer(plain.accessToken));
      expect(res.status).toBe(403);
      expect((await s.users.findById(target.id))?.banned).toBe(false);
    });

    it('bans: the access token is 401 on /me, the refresh token 401, login refused', async () => {
      const admin = await s.newUser({ roles: ['admin'] });
      const target = await s.newUser();
      const res = await s.http.post(`/admin/users/${target.id}/ban`).set(...bearer(admin.accessToken));
      expect(res.status).toBe(204);
      expect((await s.http.get('/me').set(...bearer(target.accessToken))).status).toBe(401);
      const refresh = await s.http.post('/auth/refresh').send({ refreshToken: target.refreshToken });
      expect(refresh.status).toBe(401);
      expect((await s.http.post('/auth/login').send({ email: target.email, password: 'correct horse battery staple' })).status).toBe(401);
    });

    it('revokes sessions even when the user was already banned (idempotent 204)', async () => {
      const admin = await s.newUser({ roles: ['admin'] });
      const target = await s.newUser();
      await s.users.setBanned(target.id, true);
      const res = await s.http.post(`/admin/users/${target.id}/ban`).set(...bearer(admin.accessToken));
      expect(res.status).toBe(204);
      expect((await s.http.post('/auth/refresh').send({ refreshToken: target.refreshToken })).status).toBe(401);
    });

    it('400 with a constant body on a non-UUID id, 404 on an unknown id', async () => {
      const admin = await s.newUser({ roles: ['admin'] });
      const bad = await s.http.post('/admin/users/not-a-uuid/ban').set(...bearer(admin.accessToken));
      expect(bad.status).toBe(400);
      expect(bad.body).toEqual({ message: 'invalid request' });
      const unknown = await s.http.post(`/admin/users/${randomUUID()}/ban`).set(...bearer(admin.accessToken));
      expect(unknown.status).toBe(404);
      expect(unknown.body).toEqual({ message: 'not found' });
    });
  });

  describe('POST /admin/keys/rotate', () => {
    it('is admin only', async () => {
      const plain = await s.newUser();
      expect((await s.http.post('/admin/keys/rotate')).status).toBe(401);
      expect((await s.http.post('/admin/keys/rotate').set(...bearer(plain.accessToken))).status).toBe(403);
    });

    it('rotates: JWKS has active + next + retiring, old tokens still verify, new logins use the new kid', async () => {
      const admin = await s.newUser({ roles: ['admin'] });
      const before = await s.newUser();
      const oldKid = jwtHeader(before.accessToken).kid;
      const res = await s.http.post('/admin/keys/rotate').set(...bearer(admin.accessToken));
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ active: expect.any(String), next: expect.any(String) });
      expect(res.body.active).not.toBe(oldKid);
      expect(res.body.next).not.toBe(res.body.active);

      const jwks = await s.http.get('/.well-known/jwks.json');
      const kids = jwks.body.keys.map((k: { kid: string }) => k.kid);
      expect(kids).toHaveLength(3);
      expect(kids).toEqual(expect.arrayContaining([res.body.active, res.body.next, oldKid]));

      expect((await s.http.get('/me').set(...bearer(before.accessToken))).status).toBe(200);
      const after = await s.newUser();
      expect(jwtHeader(after.accessToken).kid).toBe(res.body.active);
    });

    it('refuses a second rotation inside ROTATE_MIN_INTERVAL_SEC with a constant 429, and keeps the keys', async () => {
      const slow = await startServer({ ROTATE_MIN_INTERVAL_SEC: '900' });
      try {
        const admin = await slow.newUser({ roles: ['admin'] });
        const first = await slow.http.post('/admin/keys/rotate').set(...bearer(admin.accessToken));
        expect(first.status).toBe(200);
        const second = await slow.http.post('/admin/keys/rotate').set(...bearer(admin.accessToken));
        expect(second.status).toBe(429);
        expect(second.body).toEqual({ message: 'rotation too soon' });
        const kids = (await slow.http.get('/.well-known/jwks.json')).body.keys.map((k: { kid: string }) => k.kid);
        expect(kids).toHaveLength(3); // active, next, one retiring: the refused call changed nothing
        expect(kids).toEqual(expect.arrayContaining([first.body.active, first.body.next]));
      } finally {
        await slow.app.close();
      }
    });
  });
});
