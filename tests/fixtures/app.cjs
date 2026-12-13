'use strict';
// Shared compat fixture. Nest modules are passed in so each consumer uses its own Nest copy.
const { generateKeyPairSync } = require('node:crypto');

function generateKeys() {
  // Generated per run: never commit key material.
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

async function buildApp({ common, core, auth }) {
  const { publicKey, privateKey } = generateKeys();

  // Two guarded routes in one app: the issuer's (/me) and the resource server's (/orders).
  class MeController {
    me(user) {
      return user;
    }
    orders(user) {
      return user;
    }
  }
  const proto = MeController.prototype;
  common.Controller()(MeController);
  for (const [method, guard] of [
    ['me', auth.JwtAuthGuard],
    ['orders', auth.JwtClientAuthGuard],
  ]) {
    const desc = Object.getOwnPropertyDescriptor(proto, method);
    common.Get(method)(proto, method, desc);
    common.UseGuards(guard)(proto, method, desc);
    auth.GetUser()(proto, method, 0);
  }

  class AppModule {}
  common.Module({
    imports: [
      auth.AuthenticationModule.register({
        keys: [{ privateKey }],
        issuer: 'compat',
        audience: 'compat',
        accessTokenExpiresIn: '5m',
        refreshTokenExpiresIn: '1d',
        // Explicit store: exercises the export and keeps boot free of the in-memory warn.
        refreshTokenStore: new auth.MemoryRefreshTokenStore(),
        revocationStore: new auth.MemoryTokenRevocationStore(),
      }),
      auth.AuthenticationClientModule.register({
        keys: [{ publicKey }],
        issuer: 'compat',
        audience: 'compat',
      }),
    ],
    controllers: [MeController],
  })(AppModule);

  const app = await core.NestFactory.create(AppModule, { logger: false });
  await app.init();
  return app;
}

module.exports = { buildApp };
