import { createHmac } from 'node:crypto';
import { UsersRepository } from 'auth-server/users';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PASSWORD,
  type Stack,
  adminSession,
  bearer,
  login,
  newEmail,
  newUser,
  part,
  seedWeakUser,
  startStack,
} from './harness.js';

describe('flows (in memory)', () => {
  let stack: Stack;
  let issuer: ReturnType<typeof request>;
  let api: ReturnType<typeof request>;
  beforeAll(async () => {
    stack = await startStack();
    issuer = request(stack.issuerUrl);
    api = request(stack.apiUrl);
  });
  afterAll(() => stack.stop());

  describe('sign -> verify via JWKS', () => {
    it('resource-api accepts a token the issuer signed', async () => {
      const user = await newUser(stack);
      const res = await api.get('/notes').set(...bearer(user.accessToken));
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ owner: user.id });
      expect(part(user.accessToken, 0)).toMatchObject({ alg: 'Ed25519', typ: 'at+jwt' });
    });

    it('rejects a request without a token on both apps', async () => {
      expect((await api.get('/notes')).status).toBe(401);
      expect((await issuer.get('/me')).status).toBe(401);
    });
  });

  describe('signup and login', () => {
    it('signup policy rejection is the same answer as a duplicate email', async () => {
      const email = newEmail();
      const tooShort = await issuer.post('/auth/signup').send({ email, password: 'short' });
      expect(tooShort.status).toBe(400);
      expect((await issuer.post('/auth/signup').send({ email, password: PASSWORD })).status).toBe(201);
      const duplicate = await issuer.post('/auth/signup').send({ email, password: PASSWORD });
      expect(duplicate.status).toBe(400);
      expect(duplicate.body).toEqual(tooShort.body);
    });

    it('wrong password and unknown user are the same 401', async () => {
      const user = await newUser(stack);
      const wrong = await issuer.post('/auth/login').send({ email: user.email, password: 'wrong password here' });
      const unknown = await issuer.post('/auth/login').send({ email: newEmail(), password: PASSWORD });
      expect(wrong.status).toBe(401);
      expect(unknown.status).toBe(401);
      expect(unknown.body).toEqual(wrong.body);
    });

    it('rehashes a weaker hash on login and persists the new one', async () => {
      const weak = await seedWeakUser(stack);
      expect(weak.hash).not.toMatch(/t=3,/);
      await login(stack, weak.email);
      const stored = await stack.issuerApp.get(UsersRepository).findById(weak.id);
      expect(stored?.passwordHash).toMatch(/^\$argon2id\$.*t=3,/);
      expect(stored?.passwordHash).not.toBe(weak.hash);
      await login(stack, weak.email); // still logs in with the new hash
    });
  });

  describe('throttling', () => {
    it('answers 429 once the login limit is spent', async () => {
      const limited = await startStack({ loginLimit: { limit: 2, ttlMs: 60_000 } });
      try {
        const attempt = () =>
          request(limited.issuerUrl).post('/auth/login').send({ email: newEmail(), password: PASSWORD });
        expect((await attempt()).status).toBe(401);
        expect((await attempt()).status).toBe(401);
        expect((await attempt()).status).toBe(429);
      } finally {
        await limited.stop();
      }
    });
  });

  describe('refresh tokens', () => {
    it('rotates on refresh and revokes the family when a used token returns', async () => {
      const first = await newUser(stack);
      const refreshed = await issuer.post('/auth/refresh').send({ refreshToken: first.refreshToken });
      expect(refreshed.status).toBe(200);
      expect(refreshed.body.refreshToken).not.toBe(first.refreshToken);
      expect((await api.get('/notes').set(...bearer(refreshed.body.accessToken))).status).toBe(200);

      const reuse = await issuer.post('/auth/refresh').send({ refreshToken: first.refreshToken });
      expect(reuse.status).toBe(401);
      const successor = await issuer.post('/auth/refresh').send({ refreshToken: refreshed.body.refreshToken });
      expect(successor.status).toBe(401);
    });

    it('rejects an opaque refresh token sent as a bearer token', async () => {
      const user = await newUser(stack);
      expect((await api.get('/notes').set(...bearer(user.refreshToken))).status).toBe(401);
      expect((await issuer.get('/me').set(...bearer(user.refreshToken))).status).toBe(401);
    });
  });

  describe('algorithm confusion on resource-api', () => {
    const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

    async function forge(kind: 'hs256-jwk' | 'hs256-x' | 'none'): Promise<string> {
      const user = await newUser(stack);
      const header = part(user.accessToken, 0);
      const payload = part(user.accessToken, 1);
      const jwks = (await issuer.get('/.well-known/jwks.json')).body.keys as { kid: string; x: string }[];
      const jwk = jwks.find((k) => k.kid === header.kid);
      if (!jwk) throw new Error('signing key missing from the JWKS');
      const signingInput = (alg: string): string => `${b64({ ...header, alg })}.${b64(payload)}`;
      if (kind === 'none') return `${signingInput('none')}.`;
      const secret = kind === 'hs256-jwk' ? Buffer.from(JSON.stringify(jwk)) : Buffer.from(jwk.x, 'base64url');
      const input = signingInput('HS256');
      return `${input}.${createHmac('sha256', secret).update(input).digest('base64url')}`;
    }

    it('control: the genuine token of the same shape is accepted', async () => {
      const user = await newUser(stack);
      expect((await api.get('/notes').set(...bearer(user.accessToken))).status).toBe(200);
    });

    it.each(['hs256-jwk', 'hs256-x', 'none'] as const)('rejects %s', async (kind) => {
      const token = await forge(kind);
      expect((await api.get('/notes').set(...bearer(token))).status).toBe(401);
      expect((await issuer.get('/me').set(...bearer(token))).status).toBe(401);
    });
  });

  describe('authorization decorators', () => {
    it('@Roles / @Scopes / @RequireAmr answer 403 to a plain user, on both apps', async () => {
      const user = await newUser(stack);
      for (const [app, path] of [
        [issuer, '/demo/admin'],
        [issuer, '/demo/reports'],
        [issuer, '/demo/step-up'],
        [api, '/notes/admin'],
        [api, '/notes/reports'],
      ] as const) {
        expect((await app.get(path).set(...bearer(user.accessToken))).status, path).toBe(403);
      }
    });

    it('the admin passes @Roles and @Scopes, still fails @RequireAmr, and @Public needs no token', async () => {
      const admin = await adminSession(stack);
      for (const [app, path, status] of [
        [issuer, '/demo/admin', 200],
        [issuer, '/demo/reports', 200],
        [issuer, '/demo/step-up', 403],
        [api, '/notes/admin', 200],
        [api, '/notes/reports', 200],
      ] as const) {
        expect((await app.get(path).set(...bearer(admin.accessToken))).status, path).toBe(status);
      }
      expect((await issuer.get('/demo/public')).status).toBe(200);
      expect((await issuer.get('/demo/admin')).status).toBe(401);
    });
  });

  describe('ban', () => {
    it('a banned user with a still-valid token is 401 on the issuer (validateUser); refresh and login fail too', async () => {
      const user = await newUser(stack);
      expect((await issuer.get('/me').set(...bearer(user.accessToken))).status).toBe(200);
      const admin = await adminSession(stack);
      expect((await issuer.post(`/admin/users/${user.id}/ban`).set(...bearer(admin.accessToken))).status).toBe(204);

      expect((await issuer.get('/me').set(...bearer(user.accessToken))).status).toBe(401);
      expect((await issuer.post('/auth/refresh').send({ refreshToken: user.refreshToken })).status).toBe(401);
      expect((await issuer.post('/auth/login').send({ email: user.email, password: PASSWORD })).status).toBe(401);
      // resource-api has no validateUser: documented, the token lives until exp.
      expect((await api.get('/notes').set(...bearer(user.accessToken))).status).toBe(200);
    });
  });

  describe('logout', () => {
    it('logout revokes the access token on the issuer and the refresh token', async () => {
      const user = await newUser(stack);
      const res = await issuer
        .post('/auth/logout')
        .set(...bearer(user.accessToken))
        .send({ refreshToken: user.refreshToken });
      expect(res.status).toBe(204);
      expect((await issuer.get('/me').set(...bearer(user.accessToken))).status).toBe(401);
      expect((await issuer.post('/auth/refresh').send({ refreshToken: user.refreshToken })).status).toBe(401);
    });

    it('logout-all revokes every session of the user', async () => {
      const first = await newUser(stack);
      const second = await login(stack, first.email);
      const res = await issuer.post('/auth/logout-all').set(...bearer(first.accessToken));
      expect(res.status).toBe(204);
      expect((await issuer.get('/me').set(...bearer(first.accessToken))).status).toBe(401);
      for (const session of [first, second]) {
        expect((await issuer.post('/auth/refresh').send({ refreshToken: session.refreshToken })).status).toBe(401);
      }
    });
  });

  describe('cookie flow and CSRF', () => {
    const webOrigin = (): string => stack.config.webOrigin;

    async function cookieLogin(): Promise<string> {
      const user = await newUser(stack);
      const res = await issuer.post('/auth/login-cookie').send({ email: user.email, password: PASSWORD });
      expect(res.status).toBe(204);
      expect(res.body).toEqual({}); // the token goes in the cookie, not the body
      const cookie = (res.headers['set-cookie'] as unknown as string[]).find((c) => c.startsWith('__Host-access_token='));
      expect(cookie).toMatch(/HttpOnly/i);
      return cookie!.split(';')[0]!;
    }

    it('reads with the cookie regardless of Origin (safe method)', async () => {
      const cookie = await cookieLogin();
      expect((await issuer.get('/me').set('Cookie', cookie)).status).toBe(200);
      expect((await issuer.get('/me').set('Cookie', cookie).set('Origin', 'https://evil.example')).status).toBe(200);
    });

    it('an unsafe method with the cookie needs the allowed Origin', async () => {
      const cookie = await cookieLogin();
      const post = () => issuer.post('/auth/logout-all').set('Cookie', cookie);
      expect((await post().set('Origin', 'https://evil.example')).status).toBe(403);
      expect((await post()).status).toBe(403);
      expect((await post().set('Origin', webOrigin())).status).toBe(204);
    });

    it('logout-cookie clears the cookie and revokes the token', async () => {
      const cookie = await cookieLogin();
      const res = await issuer.post('/auth/logout-cookie').set('Cookie', cookie).set('Origin', webOrigin());
      expect(res.status).toBe(204);
      expect((res.headers['set-cookie'] as unknown as string[]).join(';')).toMatch(/__Host-access_token=;/);
      expect((await issuer.get('/me').set('Cookie', cookie)).status).toBe(401);
    });
  });
});

// SLOW (up to ~6 s of real waiting): the library's clock tolerance defaults to 0 and exp is whole seconds.
describe('expired access token (slow: real wait)', () => {
  it('is 401 on both apps once exp has passed', async () => {
    // 5 s TTL: signup + login (argon2) + a cold JWKS fetch fit before exp even on a loaded runner.
    const short = await startStack({ accessTtlSec: 5 });
    try {
      const user = await newUser(short);
      const live = await request(short.apiUrl).get('/notes').set(...bearer(user.accessToken));
      expect(live.status).toBe(200);
      // Wait from the token's own exp (whole seconds), not a fixed delay from here.
      const exp = part(user.accessToken, 1).exp as number;
      await new Promise((resolve) => setTimeout(resolve, Math.max(0, exp * 1000 + 1100 - Date.now())));
      expect((await request(short.apiUrl).get('/notes').set(...bearer(user.accessToken))).status).toBe(401);
      expect((await request(short.issuerUrl).get('/me').set(...bearer(user.accessToken))).status).toBe(401);
    } finally {
      await short.stop();
    }
  }, 20_000);
});
