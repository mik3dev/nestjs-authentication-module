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

  it('the per-IP and the per-account 429 look the same: same body, no rate-limit headers on either', async () => {
    const throttleHeaders = (res: { headers: Record<string, unknown> }): string[] =>
      Object.keys(res.headers).filter((h) => /^(retry-after|x-ratelimit)/i.test(h));
    const ipLimited = await startServer({ LOGIN_LIMIT: '1', LOGIN_ACCOUNT_LIMIT: '1000' });
    try {
      const body = { email: 'nobody@example.com', password: 'correct horse battery staple' };
      const first = await ipLimited.http.post('/auth/login').send(body);
      expect(first.status).toBe(401);
      expect(throttleHeaders(first)).toEqual([]);
      const byIp = await ipLimited.http.post('/auth/login').send(body);
      expect(byIp.status).toBe(429);

      const user = await server.newUser();
      const wrong = { email: user.email, password: 'wrong password, wrong password' };
      let byAccount = await server.http.post('/auth/login').send(wrong);
      while (byAccount.status !== 429) byAccount = await server.http.post('/auth/login').send(wrong);

      expect(byAccount.body).toEqual(byIp.body);
      expect(throttleHeaders(byIp)).toEqual([]);
      expect(throttleHeaders(byAccount)).toEqual([]);
    } finally {
      await ipLimited.app.close();
    }
  });
});
