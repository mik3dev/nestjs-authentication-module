import { AuthenticationService } from '@mik3dev/nestjs-auth';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { PASSWORD, startServer, type TestServer } from '../test-helpers.js';

describe('cookie login', () => {
  let s: TestServer;
  beforeAll(async () => {
    s = await startServer();
  });
  afterAll(async () => {
    await s.app.close();
  });

  const cookieLogin = async () => {
    const { email } = await s.newUser();
    const res = await s.http.post('/auth/login-cookie').send({ email, password: PASSWORD });
    const header = (res.headers['set-cookie'] as unknown as string[] | undefined)?.[0] ?? '';
    return { res, header, cookie: header.split(';')[0]! };
  };

  it('204 with an HttpOnly Secure SameSite=Strict Path=/ __Host-access_token cookie and no token in the body', async () => {
    const { res, header, cookie } = await cookieLogin();
    expect(res.status).toBe(204);
    expect(header).toMatch(/^__Host-access_token=[A-Za-z0-9_.-]+;/);
    expect(header).toMatch(/; Path=\//);
    expect(header).not.toMatch(/Domain=/i); // __Host- prefix rules
    expect(header).toMatch(/; HttpOnly/);
    expect(header).toMatch(/; Secure/);
    expect(header).toMatch(/; SameSite=Strict/);
    expect(header).toMatch(/; Max-Age=300/);
    expect(res.text).toBe('');
    expect(res.text).not.toContain(cookie.split('=')[1]!);
  });

  it('ban racing login-cookie: 401 and no cookie', async () => {
    const { email } = await s.newUser();
    const user = (await s.users.findByEmail(email))!;
    const auth = s.app.get(AuthenticationService);
    const issue = auth.issueSession.bind(auth);
    const spy = vi.spyOn(auth, 'issueSession').mockImplementation(async (...args) => {
      const session = await issue(...args);
      await s.users.setBanned(user.id, true);
      return session;
    });
    const res = await s.http.post('/auth/login-cookie').send({ email, password: PASSWORD });
    spy.mockRestore();
    expect(res.status).toBe(401);
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it('refuses a wrong password with 401 and no cookie', async () => {
    const { email } = await s.newUser();
    const res = await s.http.post('/auth/login-cookie').send({ email, password: 'wrong password here' });
    expect(res.status).toBe(401);
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it('GET /me with the cookie is 200 whatever the Origin (safe method)', async () => {
    const { cookie } = await cookieLogin();
    expect((await s.http.get('/me').set('Cookie', cookie)).status).toBe(200);
    const evil = await s.http.get('/me').set('Cookie', cookie).set('Origin', 'https://evil.example');
    expect(evil.status).toBe(200);
  });

  it('CSRF on an unsafe method: evil Origin 403, no Origin 403, webOrigin 204', async () => {
    const { cookie } = await cookieLogin();
    const post = () => s.http.post('/auth/logout-all').set('Cookie', cookie);
    const evil = await post().set('Origin', 'https://evil.example');
    expect(evil.status).toBe(403);
    expect(evil.text).not.toContain(cookie.split('=')[1]!);
    expect((await post()).status).toBe(403);
    expect((await post().set('Origin', s.config.webOrigin)).status).toBe(204);
  });

  it('GET /me with the cookie and Origin webOrigin is 200', async () => {
    const { cookie } = await cookieLogin();
    const res = await s.http.get('/me').set('Cookie', cookie).set('Origin', s.config.webOrigin);
    expect(res.status).toBe(200);
  });

  it('revokes the unused refresh session at login-cookie (no orphan record)', async () => {
    const revoke = vi.spyOn(s.app.get(AuthenticationService), 'revokeSession');
    await cookieLogin();
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(revoke.mock.calls[0]![0]).toHaveLength(43);
    revoke.mockRestore();
  });

  it('logout-cookie: no Origin 403; with webOrigin 204, clears the cookie and kills the token', async () => {
    const { cookie } = await cookieLogin();
    const post = () => s.http.post('/auth/logout-cookie').set('Cookie', cookie);
    expect((await post()).status).toBe(403);
    expect((await s.http.get('/me').set('Cookie', cookie)).status).toBe(200);
    const res = await post().set('Origin', s.config.webOrigin);
    expect(res.status).toBe(204);
    const header = (res.headers['set-cookie'] as unknown as string[])[0]!;
    expect(header).toMatch(/^__Host-access_token=;/);
    expect(header).toMatch(/Expires=Thu, 01 Jan 1970/);
    expect(header).toMatch(/; HttpOnly/);
    expect(header).toMatch(/; Secure/);
    expect(header).toMatch(/; SameSite=Strict/);
    expect((await s.http.get('/me').set('Cookie', cookie)).status).toBe(401);
  });

  it('Bearer still works next to the cookie extractor', async () => {
    const { accessToken } = await s.newUser();
    expect((await s.http.get('/me').set('Authorization', `Bearer ${accessToken}`)).status).toBe(200);
  });
});

describe('login throttling', () => {
  it('/auth/login and /auth/login-cookie share one budget', async () => {
    const body = { email: 'nobody@example.com', password: PASSWORD };
    for (const [first, second] of [['/auth/login', '/auth/login-cookie'], ['/auth/login-cookie', '/auth/login']] as const) {
      const s = await startServer({ LOGIN_LIMIT: '2', LOGIN_TTL_MS: '60000' });
      try {
        expect((await s.http.post(first).send(body)).status).toBe(401);
        expect((await s.http.post(second).send(body)).status).toBe(401);
        expect((await s.http.post(first).send(body)).status).toBe(429);
        expect((await s.http.post(second).send(body)).status).toBe(429);
      } finally {
        await s.app.close();
      }
    }
  });
});

describe('cookie login throttling', () => {
  it('is rate limited like login', async () => {
    const s = await startServer({ LOGIN_LIMIT: '2', LOGIN_TTL_MS: '60000' });
    try {
      const body = { email: 'nobody@example.com', password: PASSWORD };
      const codes: number[] = [];
      for (let i = 0; i < 3; i++) codes.push((await s.http.post('/auth/login-cookie').send(body)).status);
      expect(codes).toEqual([401, 401, 429]);
    } finally {
      await s.app.close();
    }
  });
});
