import type { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createApp } from '../create-app.js';
import { bearer, configFor } from '../test-helpers.js';
import { type TestIssuer, newPrivateKey, startIssuer } from '../test-issuer.js';

describe('resource-api HTTP routes', () => {
  let issuer: TestIssuer;
  let other: TestIssuer;
  let app: INestApplication;

  beforeAll(async () => {
    issuer = await startIssuer();
    // Same key (so same kid) but another audience: only the audience check can reject its tokens.
    other = await startIssuer({ privateKey: issuer.privateKey, audience: 'someone-else' });
    app = await createApp(configFor(issuer.jwksUrl), { logger: false });
  });
  afterAll(async () => {
    await app.close();
    await issuer.close();
    await other.close();
  });

  it('GET /notes without a token is 401', async () => {
    await request(app.getHttpServer()).get('/notes').expect(401);
  });

  it('GET /notes with a valid token returns the owner', async () => {
    const res = await request(app.getHttpServer())
      .get('/notes')
      .set(...bearer(await issuer.issue('user-1')))
      .expect(200);
    expect(res.body).toEqual({ owner: 'user-1' });
  });

  it('rejects a token for another audience with 401', async () => {
    await request(app.getHttpServer())
      .get('/notes')
      .set(...bearer(await other.issue('user-1')))
      .expect(401);
  });

  it('rejects a token from another issuer with 401', async () => {
    const wrongIssuer = await startIssuer({ privateKey: issuer.privateKey, issuer: 'http://other-issuer.test' });
    try {
      await request(app.getHttpServer())
        .get('/notes')
        .set(...bearer(await wrongIssuer.issue('user-1')))
        .expect(401);
    } finally {
      await wrongIssuer.close();
    }
  });

  it('rejects a token signed by an unknown key with 401', async () => {
    const stranger = await startIssuer({ privateKey: newPrivateKey() });
    try {
      await request(app.getHttpServer())
        .get('/notes')
        .set(...bearer(await stranger.issue('user-1')))
        .expect(401);
    } finally {
      await stranger.close();
    }
  });

  it('@Roles: 403 without the role, 200 with it', async () => {
    const plain = await issuer.issue('user-1', { roles: ['user'] });
    const admin = await issuer.issue('user-2', { roles: ['admin'] });
    await request(app.getHttpServer()).get('/notes/admin').set(...bearer(plain)).expect(403);
    const res = await request(app.getHttpServer()).get('/notes/admin').set(...bearer(admin)).expect(200);
    expect(res.body).toEqual({ owner: 'user-2' });
  });

  it('@Scopes: 403 without the scope, 200 with it', async () => {
    const plain = await issuer.issue('user-1', { scope: ['notes:read'] });
    const reports = await issuer.issue('user-2', { scope: ['reports:read'] });
    await request(app.getHttpServer()).get('/notes/reports').set(...bearer(plain)).expect(403);
    await request(app.getHttpServer()).get('/notes/reports').set(...bearer(reports)).expect(200);
  });
});

describe('resource-api with an unreachable JWKS', () => {
  afterEach(() => vi.useRealTimers());

  it('answers 401 (not 500), stays alive and recovers after the 30 s cooldown', async () => {
    const first = await startIssuer();
    const { port, privateKey, jwksUrl } = first;
    const token = await first.issue('user-1');
    await first.close(); // the port is closed now
    // RemoteJwks reads Date.now at construction: fake only Date, before createApp.
    vi.useFakeTimers({ toFake: ['Date'] });
    const app = await createApp(configFor(jwksUrl), { logger: false });
    let revived: TestIssuer | undefined;
    try {
      const server = app.getHttpServer();
      await request(server).get('/notes').set(...bearer(token)).expect(401);
      await request(server).get('/notes').set(...bearer(token)).expect(401);
      revived = await startIssuer({ privateKey, port }); // same key, same port
      // Inside the cooldown the JWKS is not refetched yet.
      await request(server).get('/notes').set(...bearer(token)).expect(401);
      vi.setSystemTime(Date.now() + 31_000);
      const res = await request(server).get('/notes').set(...bearer(token));
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ owner: 'user-1' });
    } finally {
      await app.close();
      await revived?.close();
    }
  });
});
