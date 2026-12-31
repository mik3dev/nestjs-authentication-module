import type { INestApplication } from '@nestjs/common';
import { createEnvelope } from '@mik3dev/auth-envelope';
import { createPasswordHasher } from '@mik3dev/auth-password';
import { AuthenticationService } from '@mik3dev/nestjs-auth';
// The error class from the app's copy of auth-password, the one its hasher throws.
import { PasswordQueueFullError, PasswordService } from '@mik3dev/nestjs-auth/password';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { type AuthServerConfig, loadAuthServerConfig } from '../config.js';
import { createApp } from '../create-app.js';
import { generateDevSecrets } from '../dev-secrets.js';
import { UsersRepository } from '../users/users.repository.js';

const PASSWORD = 'correct horse battery staple';
let counter = 0;
const newEmail = (): string => `user${++counter}@example.com`;

async function testConfig(env: Record<string, string> = {}): Promise<AuthServerConfig> {
  return loadAuthServerConfig({ ...(await generateDevSecrets()), LOGIN_LIMIT: '1000', ...env });
}

const noStack = (res: request.Response): void => {
  expect(res.status).toBeLessThan(500);
  expect(res.text).not.toMatch(/stack|\.(?:ts|js):\d+/i);
};

describe('auth-server sessions', () => {
  let app: INestApplication;
  let config: AuthServerConfig;
  let http: ReturnType<typeof request>;
  let users: UsersRepository;

  beforeAll(async () => {
    config = await testConfig();
    app = await createApp(config, { logger: false });
    http = request(app.getHttpServer());
    users = app.get(UsersRepository);
  });
  afterAll(async () => {
    await app.close();
  });
  // Spies live on the shared app: restore them even when an assertion fails.
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const signup = (email: string, password = PASSWORD) =>
    http.post('/auth/signup').send({ email, password });
  const login = (email: string, password = PASSWORD) =>
    http.post('/auth/login').send({ email, password });
  const newSession = async (): Promise<{
    email: string;
    accessToken: string;
    refreshToken: string;
  }> => {
    const email = newEmail();
    expect((await signup(email)).status).toBe(201);
    const res = await login(email);
    expect(res.status).toBe(200);
    return { email, ...res.body };
  };
  const bearer = (token: string): [string, string] => ['Authorization', `Bearer ${token}`];

  describe('signup', () => {
    it('creates a user (201 { id }) and rejects a duplicate with the same body as a policy failure', async () => {
      const email = newEmail();
      const created = await signup(email);
      expect(created.status).toBe(201);
      expect(created.body).toEqual({ id: expect.any(String) });

      const duplicate = await signup(email.toUpperCase());
      const short = await signup(newEmail(), 'short');
      expect(duplicate.status).toBe(400);
      expect(duplicate.body).toEqual({ message: 'cannot sign up' });
      expect(short.status).toBe(400);
      expect(short.body).toEqual(duplicate.body);
    });
  });

  describe('email normalization (HTTP matches the docs: trim + lowercase)', () => {
    it('signs up " A@X.com " as a@x.com: it logs in as either spelling and a duplicate is refused', async () => {
      const tag = newEmail().replace('@example.com', '');
      const created = await signup(` ${tag.toUpperCase()}@X.com `);
      expect(created.status).toBe(201);
      expect((await login(`${tag}@x.com`)).status).toBe(200);
      expect((await login(`\t${tag.toUpperCase()}@X.COM `)).status).toBe(200);
      const duplicate = await signup(`${tag}@x.com`);
      expect(duplicate.status).toBe(400);
      expect(duplicate.body).toEqual({ message: 'cannot sign up' });
    });

    it('still rejects a non-string email with the constant 400', async () => {
      const res = await http.post('/auth/signup').send({ email: ['a@x.com'], password: PASSWORD });
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ message: 'invalid request' });
    });
  });

  describe('ban racing a login', () => {
    it('refuses with 401 and revokes the new session when the user is banned between verify and issue', async () => {
      const email = newEmail();
      expect((await signup(email)).status).toBe(201);
      const user = (await users.findByEmail(email))!;
      const auth = app.get(AuthenticationService);
      const issue = auth.issueSession.bind(auth);
      vi.spyOn(auth, 'issueSession').mockImplementation(async (...args) => {
        const session = await issue(...args);
        await users.setBanned(user.id, true);
        return session;
      });
      const revokeSession = vi.spyOn(auth, 'revokeSession');
      const revokeAccess = vi.spyOn(auth, 'revokeAccessToken');
      const res = await login(email);
      expect(res.status).toBe(401);
      expect(res.text).not.toMatch(/accessToken|refreshToken/);
      expect(revokeSession).toHaveBeenCalledTimes(1);
      const issued = revokeSession.mock.calls[0]![0];
      expect(revokeAccess).toHaveBeenCalledTimes(1);
      expect((await http.post('/auth/refresh').send({ refreshToken: issued })).status).toBe(401);
    });
  });

  describe('ban racing a login, revoke failure', () => {
    it('still revokes the access token when revokeSession fails, and surfaces the store error', async () => {
      const email = newEmail();
      expect((await signup(email)).status).toBe(201);
      const user = (await users.findByEmail(email))!;
      const auth = app.get(AuthenticationService);
      const issue = auth.issueSession.bind(auth);
      vi.spyOn(auth, 'issueSession').mockImplementation(async (...args) => {
        const session = await issue(...args);
        await users.setBanned(user.id, true);
        return session;
      });
      const revokeSession = vi.spyOn(auth, 'revokeSession').mockRejectedValueOnce(new Error('store down'));
      const revokeAccess = vi.spyOn(auth, 'revokeAccessToken');
      const res = await login(email);
      expect(revokeSession).toHaveBeenCalledTimes(1);
      expect(revokeAccess).toHaveBeenCalledTimes(1);
      expect(res.status).toBe(500);
      expect(res.text).not.toContain('store down');
    });
  });

  describe('logout when a store fails', () => {
    it('logout still revokes the access token when revokeSession fails, and surfaces the error', async () => {
      const session = await newSession();
      const auth = app.get(AuthenticationService);
      const revokeSession = vi.spyOn(auth, 'revokeSession').mockRejectedValueOnce(new Error('store down'));
      const revokeAccess = vi.spyOn(auth, 'revokeAccessToken');
      const res = await http.post('/auth/logout').set(...bearer(session.accessToken)).send({ refreshToken: session.refreshToken });
      expect(revokeSession).toHaveBeenCalledTimes(1);
      expect(revokeAccess).toHaveBeenCalledTimes(1);
      expect(res.status).toBe(500);
      expect(res.text).not.toContain('store down');
      expect((await http.get('/me').set(...bearer(session.accessToken))).status).toBe(401);
    });

    it('logout-all still revokes the access token when revokeAllSessions fails, and surfaces the error', async () => {
      const session = await newSession();
      const auth = app.get(AuthenticationService);
      const revokeAll = vi.spyOn(auth, 'revokeAllSessions').mockRejectedValueOnce(new Error('store down'));
      const revokeAccess = vi.spyOn(auth, 'revokeAccessToken');
      const res = await http.post('/auth/logout-all').set(...bearer(session.accessToken));
      expect(revokeAll).toHaveBeenCalledTimes(1);
      expect(revokeAccess).toHaveBeenCalledTimes(1);
      expect(res.status).toBe(500);
      expect((await http.get('/me').set(...bearer(session.accessToken))).status).toBe(401);
    });
  });

  describe('login and /me', () => {
    it('issues a session whose access token works on /me, without the password hash', async () => {
      const { email, accessToken, refreshToken } = await newSession();
      expect(refreshToken).toHaveLength(43);
      const me = await http.get('/me').set(...bearer(accessToken));
      expect(me.status).toBe(200);
      expect(me.body).toEqual({ id: expect.any(String), email, roles: [] });
      expect(me.text).not.toMatch(/passwordHash|argon2/);
    });

    it('answers a wrong password and an unknown email with the same 401 body (and runs verifyDummy)', async () => {
      const { email } = await newSession();
      const dummy = vi.spyOn(app.get(PasswordService), 'verifyDummy');
      const wrong = await login(email, 'not the password');
      const unknown = await login(newEmail());
      expect(wrong.status).toBe(401);
      expect(unknown.status).toBe(401);
      expect(unknown.body).toEqual(wrong.body);
      expect(dummy).toHaveBeenCalledTimes(1);
      dummy.mockRestore();
    });

    /** A user whose stored hash uses weaker parameters than the app's hasher. */
    const userToUpgrade = async (): Promise<{ id: string; email: string; oldHash: string }> => {
      const envelope = createEnvelope({
        keks: [{ id: config.kekId, mode: 'aes-kw', key: Buffer.from(config.kek), current: true }],
      });
      const pepper = await envelope.open(
        config.sealedPepper.sealed,
        `boot:password-pepper:${config.sealedPepper.id}`,
      );
      // Default hasher: passes 2, while the app's hasher uses 3.
      const weak = createPasswordHasher({
        peppers: [{ id: config.sealedPepper.id, secret: pepper, current: true }],
      });
      pepper.fill(0);
      const email = newEmail();
      const oldHash = await weak.hash(PASSWORD);
      const created = await users.create({ email, passwordHash: oldHash });
      if (created === 'duplicate') throw new Error('unexpected duplicate');
      return { id: created.id, email, oldHash };
    };

    it('rehashes a hash made with weaker parameters and stores the new one', async () => {
      const { id: userId, email, oldHash } = await userToUpgrade();
      const update = vi.spyOn(users, 'updatePasswordHash');
      const res = await login(email);
      expect(res.status).toBe(200);
      expect(update).toHaveBeenCalledTimes(1);
      const [id, verifiedHash, newHash] = update.mock.calls[0]!;
      expect(id).toBe(userId);
      expect(verifiedHash).toBe(oldHash);
      expect(newHash).toMatch(/^\$argon2id\$.*t=3,/);
      expect((await users.findById(userId))?.passwordHash).toBe(newHash);
      update.mockRestore();
    });

    it('a password change during the upgrade wins: 401, and the old password stays out', async () => {
      const { id, email, oldHash } = await userToUpgrade();
      const passwords = app.get(PasswordService);
      const changed = await passwords.hash('a brand new password');
      const verifyAndRehash = passwords.verifyAndRehash.bind(passwords);
      vi.spyOn(passwords, 'verifyAndRehash').mockImplementationOnce(async (hash, password) => {
        const result = await verifyAndRehash(hash, password);
        expect(await users.updatePasswordHash(id, oldHash, changed)).toBe(true);
        return result;
      });
      const issue = vi.spyOn(app.get(AuthenticationService), 'issueSession');

      expect((await login(email)).status).toBe(401);
      expect(issue).not.toHaveBeenCalled();
      expect((await users.findById(id))?.passwordHash).toBe(changed);
      expect((await login(email)).status).toBe(401);
      expect((await login(email, 'a brand new password')).status).toBe(200);
    });

    it('rejects a refresh token used as a bearer token', async () => {
      const { refreshToken } = await newSession();
      expect((await http.get('/me').set(...bearer(refreshToken))).status).toBe(401);
    });

    it('stops honouring a still-valid token once the user is banned, and refuses their login', async () => {
      const { email, accessToken } = await newSession();
      const user = await users.findByEmail(email);
      await users.setBanned(user!.id, true);
      expect((await http.get('/me').set(...bearer(accessToken))).status).toBe(401);
      expect((await login(email)).status).toBe(401);
    });

    it('serves the JWKS', async () => {
      const res = await http.get('/.well-known/jwks.json');
      expect(res.status).toBe(200);
      expect(res.body.keys.length).toBeGreaterThanOrEqual(2);
      expect(JSON.stringify(res.body)).not.toMatch(/"d"/);
    });
  });

  describe('refresh', () => {
    it('rotates the token: the successor works and the old one is 401', async () => {
      const { refreshToken } = await newSession();
      const next = await http.post('/auth/refresh').send({ refreshToken });
      expect(next.status).toBe(200);
      expect(next.body.refreshToken).not.toBe(refreshToken);
      expect((await http.post('/auth/refresh').send({ refreshToken })).status).toBe(401);
    });

    it('lets one of two parallel refreshes win and revokes the family (successor 401)', async () => {
      const { refreshToken } = await newSession();
      const results = await Promise.all([
        http.post('/auth/refresh').send({ refreshToken }),
        http.post('/auth/refresh').send({ refreshToken }),
      ]);
      expect(results.map(r => r.status).sort()).toEqual([200, 401]);
      const winner = results.find(r => r.status === 200)!;
      expect(
        (await http.post('/auth/refresh').send({ refreshToken: winner.body.refreshToken })).status,
      ).toBe(401);
    });

    it('answers garbage and unknown tokens with 401', async () => {
      expect((await http.post('/auth/refresh').send({ refreshToken: 'x'.repeat(43) })).status).toBe(
        401,
      );
      expect((await http.post('/auth/refresh').send({ refreshToken: 'nope' })).status).toBe(401);
    });
  });

  describe('refresh of a banned or deleted user', () => {
    /** A live session, plus the sessions that later refreshes issue (so their tokens can be tried). */
    const watched = async (whileRefreshing: (id: string) => Promise<void> = async () => {}) => {
      const session = await newSession();
      const { id } = (await users.findByEmail(session.email))!;
      const auth = app.get(AuthenticationService);
      const refresh = auth.refreshSession.bind(auth);
      const issued: { accessToken: string; refreshToken: string }[] = [];
      vi.spyOn(auth, 'refreshSession').mockImplementation(async (...args) => {
        const next = await refresh(...args);
        issued.push(next);
        await whileRefreshing(id);
        return next;
      });
      return { ...session, id, issued };
    };
    const refresh = (refreshToken: string) => http.post('/auth/refresh').send({ refreshToken });
    /** Unbanned and unmocked: only a revocation can refuse the tokens now. */
    const expectRevoked = async (id: string, issued: { accessToken: string; refreshToken: string }) => {
      vi.restoreAllMocks();
      await users.setBanned(id, false);
      expect((await http.get('/me').set(...bearer(issued.accessToken))).status).toBe(401);
      expect((await refresh(issued.refreshToken)).status).toBe(401);
    };

    it('a banned user with a live refresh token gets the constant 401 and the new tokens are revoked', async () => {
      const { id, refreshToken, issued } = await watched();
      // Banned without revokeAllSessions (it failed, or the refresh raced it).
      await users.setBanned(id, true);
      const res = await refresh(refreshToken);
      expect(res.status).toBe(401);
      expect(res.body).toEqual((await refresh('x'.repeat(43))).body);
      expect(res.text).not.toMatch(/accessToken|refreshToken/);
      expect(res.headers['set-cookie']).toBeUndefined();
      await expectRevoked(id, issued[0]!);
    });

    it('refuses when the ban lands during the refresh', async () => {
      const { id, refreshToken, issued } = await watched((userId) => users.setBanned(userId, true));
      expect((await refresh(refreshToken)).status).toBe(401);
      await expectRevoked(id, issued[0]!);
    });

    it('refuses a user that no longer exists', async () => {
      const { id, refreshToken, issued } = await watched();
      vi.spyOn(users, 'findById').mockResolvedValue(undefined);
      expect((await refresh(refreshToken)).status).toBe(401);
      await expectRevoked(id, issued[0]!);
    });

    it('one failed user lookup does not end the session: the old token is already used up', async () => {
      const { refreshToken } = await watched();
      vi.spyOn(users, 'findById').mockRejectedValueOnce(new Error('connection lost'));
      expect((await refresh(refreshToken)).status).toBe(200);
    });

    it('a user lookup that keeps failing is a 500 without tokens', async () => {
      const { refreshToken } = await watched();
      vi.spyOn(users, 'findById').mockRejectedValue(new Error('connection lost'));
      const res = await refresh(refreshToken);
      expect(res.status).toBe(500);
      expect(res.text).not.toMatch(/accessToken|refreshToken|connection lost/);
    });
  });

  describe('password queue full', () => {
    const BUSY = { statusCode: 503, message: 'Service Unavailable' };
    const full = () => Promise.reject(new PasswordQueueFullError());

    it('the app hasher has a finite queue', async () => {
      const passwords = app.get(PasswordService);
      const results = await Promise.allSettled(Array.from({ length: 64 }, () => passwords.hash(PASSWORD)));
      const refused = results.filter((r) => r.status === 'rejected');
      expect(refused.length).toBeGreaterThan(0);
      for (const r of refused) expect(r.reason).toBeInstanceOf(PasswordQueueFullError);
    });

    it('signup answers a constant 503', async () => {
      vi.spyOn(app.get(PasswordService), 'hash').mockImplementation(full);
      const res = await signup(newEmail());
      expect(res.status).toBe(503);
      expect(res.body).toEqual(BUSY);
    });

    it.each(['/auth/login', '/auth/login-cookie'])('%s answers the same 503, known user or not', async (path) => {
      const { email } = await newSession();
      const passwords = app.get(PasswordService);
      vi.spyOn(passwords, 'verifyAndRehash').mockImplementation(full);
      vi.spyOn(passwords, 'verifyDummy').mockImplementation(full);
      for (const who of [email, newEmail()]) {
        const res = await http.post(path).send({ email: who, password: PASSWORD });
        expect(res.status).toBe(503);
        expect(res.body).toEqual(BUSY);
        expect(res.headers['set-cookie']).toBeUndefined();
      }
    });
  });

  describe('logout', () => {
    it('revokes the refresh token and the current access token before exp', async () => {
      const { accessToken, refreshToken } = await newSession();
      expect((await http.get('/me').set(...bearer(accessToken))).status).toBe(200);
      const out = await http
        .post('/auth/logout')
        .set(...bearer(accessToken))
        .send({ refreshToken });
      expect(out.status).toBe(204);
      expect((await http.get('/me').set(...bearer(accessToken))).status).toBe(401);
      expect((await http.post('/auth/refresh').send({ refreshToken })).status).toBe(401);
    });

    it('needs a bearer token', async () => {
      const { refreshToken } = await newSession();
      expect((await http.post('/auth/logout').send({ refreshToken })).status).toBe(401);
    });

    it('logout-all revokes every session of the user', async () => {
      const first = await newSession();
      const second = await login(first.email);
      expect(second.status).toBe(200);
      const out = await http.post('/auth/logout-all').set(...bearer(first.accessToken));
      expect(out.status).toBe(204);
      for (const refreshToken of [first.refreshToken, second.body.refreshToken]) {
        expect((await http.post('/auth/refresh').send({ refreshToken })).status).toBe(401);
      }
      expect((await http.get('/me').set(...bearer(first.accessToken))).status).toBe(401);
    });
  });

  describe('malformed bodies', () => {
    const email = 'body@example.com';
    const valid = {
      signup: { email, password: PASSWORD },
      login: { email, password: PASSWORD },
      refresh: { refreshToken: 'a'.repeat(43) },
      logout: { refreshToken: 'a'.repeat(43) },
    };
    const endpoints = ['signup', 'login', 'refresh', 'logout'] as const;
    const field = (name: (typeof endpoints)[number]): string =>
      name === 'refresh' || name === 'logout' ? 'refreshToken' : 'password';
    const post = (name: (typeof endpoints)[number], token: string): request.Test => {
      const req = http.post(`/auth/${name}`);
      return name === 'logout' ? req.set(...bearer(token)) : req;
    };
    const cases = endpoints.flatMap(
      name =>
        [
          [
            name,
            'invalid JSON',
            400,
            (t: string) => post(name, t).set('Content-Type', 'application/json').send('{not json'),
          ],
          [
            name,
            '11 kB body',
            413,
            (t: string) =>
              post(name, t).send({ ...valid[name], [field(name)]: 'a'.repeat(11 * 1024) }),
          ],
          [
            name,
            'extra field',
            400,
            (t: string) => post(name, t).send({ ...valid[name], admin: true }),
          ],
          [
            name,
            'wrong-type field',
            400,
            (t: string) => post(name, t).send({ ...valid[name], [field(name)]: 12345678 }),
          ],
          [name, 'missing body', 400, (t: string) => post(name, t)],
        ] as const,
    );
    it.each(cases)('%s: %s -> %i, constant body, no stack', async (_name, _case, status, send) => {
      const { accessToken } = await newSession();
      const res = await send(accessToken);
      expect(res.status).toBe(status);
      noStack(res);
      // Never a validator constraint list or parser detail.
      expect(res.body).toEqual({ message: 'invalid request' });
    });

    it('rejects over-long fields with the same constant body', async () => {
      const res = await http.post('/auth/login').send({ email, password: 'a'.repeat(2000) });
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ message: 'invalid request' });
      const long = await http.post('/auth/refresh').send({ refreshToken: 'a'.repeat(129) });
      expect(long.body).toEqual({ message: 'invalid request' });
    });
  });
});

describe('auth-server throttling', () => {
  it('answers 429 after the login limit', async () => {
    const app = await createApp(await testConfig({ LOGIN_LIMIT: '2', LOGIN_TTL_MS: '60000' }), {
      logger: false,
    });
    try {
      const http = request(app.getHttpServer());
      const attempt = () =>
        http.post('/auth/login').send({ email: 'a@example.com', password: PASSWORD });
      expect((await attempt()).status).toBe(401);
      expect((await attempt()).status).toBe(401);
      expect((await attempt()).status).toBe(429);
    } finally {
      await app.close();
    }
  });
});

describe('auth-server restart', () => {
  it('a token issued by one app still validates on a second app built from the same config', async () => {
    const config = await testConfig();
    const first = await createApp(config, { logger: false });
    const email = newEmail();
    let token: string;
    let user: Awaited<ReturnType<UsersRepository['findById']>>;
    try {
      const http = request(first.getHttpServer());
      expect((await http.post('/auth/signup').send({ email, password: PASSWORD })).status).toBe(201);
      token = (await http.post('/auth/login').send({ email, password: PASSWORD })).body.accessToken;
      user = await first.get(UsersRepository).findByEmail(email);
    } finally {
      await first.close();
    }
    const second = await createApp(config, { logger: false });
    try {
      // The memory users do not survive a restart; a shared database would: model it.
      vi.spyOn(second.get(UsersRepository), 'findById').mockResolvedValue(user);
      const me = await request(second.getHttpServer()).get('/me').set('Authorization', `Bearer ${token}`);
      expect(me.status).toBe(200);
      expect(me.body.email).toBe(email);
    } finally {
      await second.close();
    }
  });
});
