import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer, type TestServer } from '../test-helpers.js';

// sessionMaxAge is the absolute cap: refreshing never extends a session past it.
describe('session max age (SESSION_MAX_AGE_SEC)', () => {
  let server: TestServer;
  beforeAll(async () => {
    server = await startServer({ SESSION_MAX_AGE_SEC: '2' });
  });
  afterAll(async () => {
    await server.app.close();
  });

  it('caps the access TTL and refuses a refresh past the session deadline (401)', async () => {
    const user = await server.newUser();
    const login = await server.http.post('/auth/login').send({ email: user.email, password: 'correct horse battery staple' });
    expect(login.body.expiresIn).toBeLessThanOrEqual(2);
    // The library refuses a refresh with < 1 s left to the deadline.
    await new Promise((resolve) => setTimeout(resolve, 1_200));
    const res = await server.http.post('/auth/refresh').send({ refreshToken: user.refreshToken });
    expect(res.status).toBe(401);
  });
});
