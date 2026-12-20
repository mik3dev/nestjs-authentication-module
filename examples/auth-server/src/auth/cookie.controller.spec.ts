import { afterAll, beforeAll, describe, expect, it } from 'vitest';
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

  it('204 with an HttpOnly Secure SameSite=Strict Path=/ access_token cookie and no token in the body', async () => {
    const { res, header, cookie } = await cookieLogin();
    expect(res.status).toBe(204);
    expect(header).toMatch(/^access_token=[A-Za-z0-9_.-]+;/);
    expect(header).toMatch(/; Path=\//);
    expect(header).toMatch(/; HttpOnly/);
    expect(header).toMatch(/; Secure/);
    expect(header).toMatch(/; SameSite=Strict/);
    expect(header).toMatch(/; Max-Age=300/);
    expect(res.text).toBe('');
    expect(res.text).not.toContain(cookie.split('=')[1]!);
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

  it('Bearer still works next to the cookie extractor', async () => {
    const { accessToken } = await s.newUser();
    expect((await s.http.get('/me').set('Authorization', `Bearer ${accessToken}`)).status).toBe(200);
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
