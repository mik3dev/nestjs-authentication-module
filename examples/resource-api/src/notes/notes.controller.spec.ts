import type { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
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
  it('answers 401 (not 500) and stays alive', async () => {
    const dead = await startIssuer();
    const token = await dead.issue('user-1');
    const jwksUrl = dead.jwksUrl; // the port is closed once the issuer stops
    await dead.close();
    const app = await createApp(configFor(jwksUrl), { logger: false });
    try {
      const server = app.getHttpServer();
      await request(server).get('/notes').set(...bearer(token)).expect(401);
      await request(server).get('/notes').set(...bearer(token)).expect(401);
    } finally {
      await app.close();
    }
  });
});
