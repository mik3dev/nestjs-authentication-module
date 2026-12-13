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

  test('signed access token is accepted and user is injected', async () => {
    const token = await app.get(auth.AuthenticationService).signAccessToken({ sub: 'u1' });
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

  test('issuer and client guards coexist in one app', async () => {
    const service = app.get(auth.AuthenticationService);
    const access = await service.signAccessToken({ sub: 'u1' });
    const refresh = await service.signRefreshToken({ sub: 'u1' });
    for (const path of ['/me', '/orders']) {
      await request(server).get(path).expect(401);
      const ok = await request(server).get(path).set('Authorization', `Bearer ${access}`).expect(200);
      assert.equal(ok.body.sub, 'u1');
      await request(server).get(path).set('Authorization', `Bearer ${refresh}`).expect(401);
    }
  });
}

module.exports = { registerCases };
