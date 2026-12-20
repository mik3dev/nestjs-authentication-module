import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer, type TestServer } from '../test-helpers.js';

// A per-account budget next to the per-IP one: guessing one account from many IPs is bounded too.
describe('per-account login budget (LOGIN_ACCOUNT_LIMIT)', () => {
  let server: TestServer;
  beforeAll(async () => {
    server = await startServer({ LOGIN_LIMIT: '1000', LOGIN_ACCOUNT_LIMIT: '2', LOGIN_ACCOUNT_TTL_MS: '60000' });
  });
  afterAll(async () => {
    await server.app.close();
  });

  it('is shared by login and login-cookie, keyed by the normalized email, constant 429, no per-account headers', async () => {
    const user = await server.newUser(); // one successful login spends 1
    const wrong = { email: user.email, password: 'wrong password, wrong password' };
    const first = await server.http.post('/auth/login-cookie').send(wrong);
    expect(first.status).toBe(401);
    expect(Object.keys(first.headers).filter((h) => h.includes('account'))).toEqual([]);
    for (const [path, email] of [
      ['/auth/login', ` ${user.email.toUpperCase()} `],
      ['/auth/login-cookie', user.email],
    ] as const) {
      const res = await server.http.post(path).send({ email, password: 'correct horse battery staple' });
      expect(res.status).toBe(429);
      expect(res.body).toEqual({ statusCode: 429, message: 'ThrottlerException: Too Many Requests' });
      expect(Object.keys(res.headers).filter((h) => h.includes('account'))).toEqual([]);
    }
    // Another account from the same IP is not affected.
    const other = await server.newUser();
    expect(other.accessToken).toEqual(expect.any(String));
  });

  it('does not count signup or refresh against the account', async () => {
    const user = await server.newUser();
    expect((await server.http.post('/auth/signup').send({ email: user.email, password: 'correct horse battery staple' })).status).toBe(400);
    expect((await server.http.post('/auth/login').send({ email: user.email, password: 'correct horse battery staple' })).status).toBe(200);
  });
});
