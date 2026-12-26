'use strict';
// Behaviour every consumer must observe, regardless of Nest major or module format.
const assert = require('node:assert/strict');

function registerCases({ test, before, after }, { buildApp, nest, auth, request }) {
  let app;
  let server;
  before(async () => {
    app = await buildApp({ ...nest, auth });
    server = app.getHttpServer();
  });
  after(async () => app && (await app.close()));

  test('protected route rejects missing token', async () => {
    await request(server).get('/me').expect(401);
  });

  test('global guard: /me is closed by default and /health is public', async () => {
    await request(server).get('/me').expect(401);
    const res = await request(server).get('/health').expect(200);
    assert.deepEqual(res.body, { ok: true });
  });

  test('@Roles: 403 without the role, 200 with it', async () => {
    const service = app.get(auth.AuthenticationService);
    const plain = await service.issueSession('u1', { amr: ['pwd'] });
    await request(server).get('/admin').expect(401);
    await request(server)
      .get('/admin')
      .set('Authorization', `Bearer ${plain.accessToken}`)
      .expect(403);
    const admin = await service.issueSession('u1', { amr: ['pwd'], roles: ['admin'] });
    const ok = await request(server)
      .get('/admin')
      .set('Authorization', `Bearer ${admin.accessToken}`)
      .expect(200);
    assert.deepEqual(ok.body.roles, ['admin']);
  });

  test('signed access token is accepted and user is injected', async () => {
    const session = await app.get(auth.AuthenticationService).issueSession('u1', { amr: ['pwd'] });
    const token = session.accessToken;
    const res = await request(server)
      .get('/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    assert.equal(res.body.sub, 'u1');
  });

  test('jwks endpoint exposes one Ed25519 key with a thumbprint kid', async () => {
    const res = await request(server).get('/.well-known/jwks.json').expect(200);
    assert.equal(res.body.keys.length, 1);
    const [jwk] = res.body.keys;
    assert.equal(jwk.kty, 'OKP');
    assert.equal(jwk.crv, 'Ed25519');
    assert.equal(jwk.alg, 'Ed25519');
    assert.equal(jwk.kid.length, 43);
    assert.equal(jwk.d, undefined);
  });

  test('jwksRoute: false removes the endpoint and keeps the guards working', async () => {
    for (const useAsync of [false, true]) {
      const off = await buildApp({ ...nest, auth, jwksRoute: false, useAsync });
      try {
        await request(off.getHttpServer()).get('/.well-known/jwks.json').expect(404);
        const session = await off
          .get(auth.AuthenticationService)
          .issueSession('u1', { amr: ['pwd'] });
        await request(off.getHttpServer())
          .get('/me')
          .set('Authorization', `Bearer ${session.accessToken}`)
          .expect(200);
      } finally {
        await off.close();
      }
    }
  });

  test('issuer and client guards coexist in one app', async () => {
    const service = app.get(auth.AuthenticationService);
    const session = await service.issueSession('u1', { amr: ['pwd'] });
    const access = session.accessToken;
    const refresh = session.refreshToken;
    for (const path of ['/me', '/orders']) {
      await request(server).get(path).expect(401);
      const ok = await request(server)
        .get(path)
        .set('Authorization', `Bearer ${access}`)
        .expect(200);
      assert.equal(ok.body.sub, 'u1');
      await request(server).get(path).set('Authorization', `Bearer ${refresh}`).expect(401);
    }
  });

  test('refreshSession rotates and the old refresh token is rejected', async () => {
    const service = app.get(auth.AuthenticationService);
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    const second = await service.refreshSession(first.refreshToken);
    assert.equal(second.tokenType, 'Bearer');
    assert.notEqual(second.refreshToken, first.refreshToken);
    const ok = await request(server)
      .get('/me')
      .set('Authorization', `Bearer ${second.accessToken}`)
      .expect(200);
    assert.equal(ok.body.sub, 'u1');
    await assert.rejects(service.refreshSession(first.refreshToken), error => {
      assert.equal(error.getStatus(), 401);
      return true;
    });
  });
  test('revokeAccessToken denies the same token on the next request', async () => {
    const service = app.get(auth.AuthenticationService);
    const session = await service.issueSession('u-revoke', { amr: ['pwd'] });
    const bearer = `Bearer ${session.accessToken}`;
    const ok = await request(server).get('/me').set('Authorization', bearer).expect(200);
    await service.revokeAccessToken(ok.body);
    await request(server).get('/me').set('Authorization', bearer).expect(401);
    const fresh = await service.issueSession('u-revoke', { amr: ['pwd'] });
    await request(server)
      .get('/me')
      .set('Authorization', `Bearer ${fresh.accessToken}`)
      .expect(200);
  });
}

module.exports = { registerCases };
