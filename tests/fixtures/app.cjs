'use strict';
// Shared compat fixture. Nest modules are passed in so each consumer uses its own Nest copy.
const { generateKeyPairSync } = require('node:crypto');

function generateKeys() {
  // Generated per run: never commit key material.
  return generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

async function buildApp({ common, core, auth }) {
  const { publicKey, privateKey } = generateKeys();

  class MeController {
    me(user) {
      return user;
    }
  }
  const proto = MeController.prototype;
  const desc = Object.getOwnPropertyDescriptor(proto, 'me');
  common.Controller()(MeController);
  common.Get('me')(proto, 'me', desc);
  common.UseGuards(auth.JwtAuthGuard)(proto, 'me', desc);
  auth.GetUser()(proto, 'me', 0);

  class AppModule {}
  common.Module({
    imports: [
      auth.AuthenticationModule.register({
        privateKey,
        publicKey,
        issuer: 'compat',
        audience: 'compat',
        accessTokenExpiresIn: '5m',
        refreshTokenExpiresIn: '1d',
      }),
    ],
    controllers: [MeController],
  })(AppModule);

  const app = await core.NestFactory.create(AppModule, { logger: false });
  await app.init();
  return app;
}

module.exports = { buildApp };
