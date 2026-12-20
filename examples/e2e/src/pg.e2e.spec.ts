import { UsersRepository } from 'auth-server/users';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PASSWORD, type Stack, bearer, login, newUser, seedWeakUser, startStack, freshSchema } from './harness.js';

// Storage-sensitive flows against Postgres (users, refresh tokens, revocation shared with resource-api).
describe.skipIf(!process.env.DATABASE_URL)('flows (Postgres)', () => {
  let stack: Stack;
  let drop: () => Promise<void>;
  let issuer: ReturnType<typeof request>;
  let api: ReturnType<typeof request>;
  beforeAll(async () => {
    const schema = await freshSchema(process.env.DATABASE_URL as string);
    drop = schema.drop;
    try {
      stack = await startStack({ databaseUrl: schema.url });
    } catch (error) {
      await drop();
      throw error;
    }
    issuer = request(stack.issuerUrl);
    api = request(stack.apiUrl);
  });
  afterAll(async () => {
    await stack?.stop();
    await drop?.();
  });

  it('login, refresh rotation and reuse detection', async () => {
    const user = await newUser(stack);
    const refreshed = await issuer.post('/auth/refresh').send({ refreshToken: user.refreshToken });
    expect(refreshed.status).toBe(200);
    expect((await api.get('/notes').set(...bearer(refreshed.body.accessToken))).status).toBe(200);
    expect((await issuer.post('/auth/refresh').send({ refreshToken: user.refreshToken })).status).toBe(401);
    expect((await issuer.post('/auth/refresh').send({ refreshToken: refreshed.body.refreshToken })).status).toBe(401);
  });

  it('parallel refresh with one token: exactly one wins, then the family is dead', async () => {
    const user = await newUser(stack);
    const results = await Promise.all(
      [1, 2].map(() => issuer.post('/auth/refresh').send({ refreshToken: user.refreshToken })),
    );
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    const winner = results.find((r) => r.status === 200)!;
    expect((await issuer.post('/auth/refresh').send({ refreshToken: winner.body.refreshToken })).status).toBe(401);
  });

  it('logout: the access token is 401 on the issuer and on resource-api (shared denylist)', async () => {
    const user = await newUser(stack);
    expect((await api.get('/notes').set(...bearer(user.accessToken))).status).toBe(200);
    const res = await issuer
      .post('/auth/logout')
      .set(...bearer(user.accessToken))
      .send({ refreshToken: user.refreshToken });
    expect(res.status).toBe(204);
    expect((await issuer.get('/me').set(...bearer(user.accessToken))).status).toBe(401);
    expect((await api.get('/notes').set(...bearer(user.accessToken))).status).toBe(401);
    expect((await issuer.post('/auth/refresh').send({ refreshToken: user.refreshToken })).status).toBe(401);
  });

  it('logout-all kills every refresh family and the caller\'s access token, not other access tokens', async () => {
    const first = await newUser(stack);
    const second = await login(stack, first.email);
    expect((await issuer.post('/auth/logout-all').set(...bearer(first.accessToken))).status).toBe(204);
    expect((await api.get('/notes').set(...bearer(first.accessToken))).status).toBe(401);
    // Only the caller's access token is denylisted: the other session's lives until exp.
    expect((await api.get('/notes').set(...bearer(second.accessToken))).status).toBe(200);
    for (const session of [first, second]) {
      expect((await issuer.post('/auth/refresh').send({ refreshToken: session.refreshToken })).status).toBe(401);
    }
  });

  it('persists the rehash of a weaker hash', async () => {
    const weak = await seedWeakUser(stack);
    await login(stack, weak.email);
    const stored = await stack.issuerApp.get(UsersRepository).findById(weak.id);
    expect(stored?.passwordHash).toMatch(/^\$argon2id\$.*t=3,/);
    expect(stored?.passwordHash).not.toBe(weak.hash);
    expect((await issuer.post('/auth/login').send({ email: weak.email, password: PASSWORD })).status).toBe(200);
  });
});
