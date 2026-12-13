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

  // The issuer's global guard (on by default) protects /me and /admin. /orders takes tokens
  // checked by the resource server, so it opts out of the global guard and uses its own guard.
  class MeController {
    me(user) {
      return user;
    }
    orders(user) {
      return user;
    }
    health() {
      return { ok: true };
    }
    admin(user) {
      return user;
    }
  }
  const proto = MeController.prototype;
  common.Controller()(MeController);
  const routes = [
    { method: 'me', decorators: [] },
    { method: 'orders', decorators: [auth.Public(), common.UseGuards(auth.JwtClientAuthGuard)] },
    { method: 'health', decorators: [auth.Public()], user: false },
    { method: 'admin', decorators: [auth.Roles('admin')] },
  ];
  for (const { method, decorators, user } of routes) {
    const desc = Object.getOwnPropertyDescriptor(proto, method);
    common.Get(method)(proto, method, desc);
    for (const decorate of decorators) decorate(proto, method, desc);
    if (user !== false) auth.CurrentUser()(proto, method, 0);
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
        // The issuer's global guard is the one that is on.
        globalGuard: false,
      }),
    ],
    controllers: [MeController],
  })(AppModule);

  const app = await core.NestFactory.create(AppModule, { logger: false });
  await app.init();
  return app;
}

module.exports = { buildApp };
