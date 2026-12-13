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

  test('jwks endpoint exposes one RS256 key', async () => {
    const res = await request(server).get('/.well-known/jwks.json').expect(200);
    assert.equal(res.body.keys.length, 1);
    assert.equal(res.body.keys[0].alg, 'RS256');
    assert.ok(res.body.keys[0].n.length > 100);
  });
}

module.exports = { registerCases };
