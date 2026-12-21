import { randomBytes } from 'node:crypto';
import { UsersRepository } from 'auth-server/users';
import { Pool } from 'pg';
import { createApp as createApi } from 'resource-api/create-app';
import { loadResourceApiConfig } from 'resource-api/config';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PASSWORD,
  type Stack,
  bearer,
  dropRole,
  freshSchema,
  login,
  newUser,
  seedWeakUser,
  startStack,
} from './harness.js';

const PERMISSION_DENIED = '42501';

// Storage-sensitive flows against Postgres (users, refresh tokens, revocation shared with resource-api).
describe.skipIf(!process.env.DATABASE_URL)('flows (Postgres)', () => {
  let stack: Stack;
  let drop: () => Promise<void>;
  let issuer: ReturnType<typeof request>;
  let api: ReturnType<typeof request>;
  // resource-api's least-privilege role (cluster-wide, so a random name per run, dropped after).
  const readerRole = { name: `e2e_reader_${randomBytes(4).toString('hex')}`, password: randomBytes(18).toString('base64url') };
  beforeAll(async () => {
    const schema = await freshSchema(process.env.DATABASE_URL as string);
    drop = async () => {
      await schema.drop();
      await dropRole(process.env.DATABASE_URL as string, readerRole.name);
    };
    try {
      stack = await startStack({ databaseUrl: schema.url, readerRole });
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

  it('resource-api reads the denylist as the reader role: it cannot write any issuer table', async () => {
    const reader = new Pool({ connectionString: stack.revocationUrl });
    try {
      expect((await reader.query('SELECT current_user AS u')).rows[0].u).toBe(readerRole.name);
      for (const sql of [
        "INSERT INTO revoked_jtis (jti, expires_at) VALUES ('x', 1)",
        "INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at) VALUES ('h', 'f', 's', 1)",
        "UPDATE users SET roles = '{admin}'",
        'SELECT 1 FROM refresh_tokens',
      ]) {
        await expect(reader.query(sql), sql).rejects.toMatchObject({ code: PERMISSION_DENIED });
      }
    } finally {
      await reader.end();
    }
  });

  it('resource-api refuses to boot (constant error) when the issuer schema is missing: it never migrates', async () => {
    const empty = await freshSchema(process.env.DATABASE_URL as string);
    try {
      const config = loadResourceApiConfig({
        ISSUER: stack.issuerUrl,
        AUDIENCE: stack.config.audience,
        JWKS_URL: `${stack.issuerUrl}/.well-known/jwks.json`,
        DEV_INSECURE_JWKS: '1',
        REVOCATION_DATABASE_URL: empty.url,
      });
      await expect(createApi(config, { logger: false })).rejects.toThrow(/^revocation store unavailable$/);
      const probe = new Pool({ connectionString: empty.url });
      try {
        const { rows } = await probe.query("SELECT count(*)::int AS n FROM pg_tables WHERE schemaname = current_schema()");
        expect(rows[0].n).toBe(0);
      } finally {
        await probe.end();
      }
    } finally {
      await empty.drop();
    }
  });

  it('resource-api refuses to boot (constant error) as a role that exists but lacks SELECT on revoked_jtis', async () => {
    const reader = new Pool({ connectionString: stack.revocationUrl });
    const schema = (await reader.query('SELECT current_schema() AS s').finally(() => reader.end())).rows[0].s as string;
    const role = { name: `e2e_nogrant_${randomBytes(4).toString('hex')}`, password: randomBytes(18).toString('base64url') };
    const admin = new Pool({ connectionString: process.env.DATABASE_URL });
    try {
      // USAGE on the schema (so the table is visible) but no SELECT grant on revoked_jtis.
      await admin.query(`CREATE ROLE "${role.name}" LOGIN PASSWORD '${role.password}'`);
      await admin.query(`GRANT USAGE ON SCHEMA "${schema}" TO "${role.name}"`);
      const url = new URL(stack.revocationUrl as string);
      url.username = role.name;
      url.password = role.password;
      const config = loadResourceApiConfig({
        ISSUER: stack.issuerUrl,
        AUDIENCE: stack.config.audience,
        JWKS_URL: `${stack.issuerUrl}/.well-known/jwks.json`,
        DEV_INSECURE_JWKS: '1',
        REVOCATION_DATABASE_URL: url.toString(),
      });
      await expect(createApi(config, { logger: false })).rejects.toThrow(/^revocation store unavailable$/);
    } finally {
      await admin.query(`REVOKE ALL ON SCHEMA "${schema}" FROM "${role.name}"`).catch(() => undefined);
      await admin.query(`DROP ROLE IF EXISTS "${role.name}"`);
      await admin.end();
    }
  });
});
