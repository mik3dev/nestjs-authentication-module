'use strict';
// Shared compat fixture for the /envelope and /password subpaths. Nest and the library namespaces
// are passed in so each consumer uses its own Nest copy and its own module format.
// Mirrors packages/nestjs-auth/src/modules.integration.spec.ts (sealed signing key + pepper).
const assert = require('node:assert/strict');
const { generateKeyPairSync, randomBytes } = require('node:crypto');

const SIGNING_CONTEXT = 'signing-key:main';
const PEPPER_CONTEXT = 'password-pepper:p1';
const PASSWORD = 'correct horse battery staple';
// Smallest allowed argon2id cost: keeps the run fast.
const FAST = { memoryKiB: 19456, passes: 2 };

async function sealSecrets(rawEnvelope) {
  // Generated per run: never commit key material.
  const kek = { id: 'k1', mode: 'aes-kw', key: rawEnvelope.generateKek('aes-kw').key, current: true };
  const { privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const standalone = rawEnvelope.createEnvelope({ keks: [kek] });
  return {
    kek,
    sealedPem: await standalone.seal(privateKey, SIGNING_CONTEXT),
    sealedPepper: await standalone.seal(randomBytes(32), PEPPER_CONTEXT),
  };
}

function defineAuthController({ common, auth, password }, users) {
  class AuthController {
    constructor(passwords, authService) {
      this.passwords = passwords;
      this.authService = authService;
    }
    async login(pw) {
      if (typeof pw !== 'string') return { error: 'bad' };
      const result = await this.passwords.verifyAndRehash(users.hash, pw);
      if (!result.ok) return { error: 'bad' };
      if (result.newHash) users.hash = result.newHash;
      return this.authService.issueSession('u1', { amr: ['pwd'] });
    }
    me(user) {
      return { sub: user.sub };
    }
  }
  // Plain JS has no decorator metadata: constructor tokens are explicit.
  common.Inject(password.PasswordService)(AuthController, undefined, 0);
  common.Inject(auth.AuthenticationService)(AuthController, undefined, 1);
  common.Controller()(AuthController);
  const proto = AuthController.prototype;
  const login = Object.getOwnPropertyDescriptor(proto, 'login');
  common.Post('login')(proto, 'login', login);
  auth.Public()(proto, 'login', login);
  common.Body('password')(proto, 'login', 0);
  const me = Object.getOwnPropertyDescriptor(proto, 'me');
  common.Get('me')(proto, 'me', me);
  auth.CurrentUser()(proto, 'me', 0);
  return AuthController;
}

async function buildModulesApp({ common, core, auth, envelope, password, rawEnvelope }) {
  const { kek, sealedPem, sealedPepper } = await sealSecrets(rawEnvelope);
  const users = { hash: '' };
  const opened = {};

  class AppModule {}
  common.Module({
    imports: [
      envelope.EnvelopeModule.registerAsync({ useFactory: () => ({ keks: [kek] }) }),
      password.PasswordModule.registerAsync({
        inject: [envelope.ENVELOPE],
        useFactory: async env => {
          // Return the opened pepper un-zeroed: the module zeroes it after the hasher copies it.
          opened.pepper = await env.open(sealedPepper, PEPPER_CONTEXT);
          return { hasher: { ...FAST, peppers: [{ id: 'p1', secret: opened.pepper, current: true }] } };
        },
      }),
      auth.AuthenticationModule.registerAsync({
        inject: [envelope.ENVELOPE],
        useFactory: async env => {
          const key = await env.open(sealedPem, SIGNING_CONTEXT);
          try {
            return {
              keys: [{ privateKey: key.toString('utf8') }],
              issuer: 'compat',
              audience: 'compat',
              accessTokenExpiresIn: '5m',
              refreshTokenExpiresIn: '1d',
              refreshTokenStore: new auth.MemoryRefreshTokenStore(),
            };
          } finally {
            key.fill(0);
          }
        },
      }),
    ],
    controllers: [defineAuthController({ common, auth, password }, users)],
  })(AppModule);

  const app = await core.NestFactory.create(AppModule, { logger: false });
  await app.init();
  return { app, users, opened };
}

function registerModuleCases({ test, before, after }, { nest, auth, envelope, password, rawEnvelope, request }) {
  let ctx;
  before(async () => {
    ctx = await buildModulesApp({ ...nest, auth, envelope, password, rawEnvelope });
  });
  after(async () => ctx && (await ctx.app.close()));

  test('ENVELOPE is injectable and opens what it seals', async () => {
    const env = ctx.app.get(envelope.ENVELOPE);
    const sealed = await env.seal('hello', 'compat:ctx');
    assert.equal((await env.open(sealed, 'compat:ctx')).toString('utf8'), 'hello');
    await assert.rejects(env.open(sealed, 'compat:other'), { message: 'envelope open failed' });
  });

  test('the opened pepper was zeroed after the hasher copied it', async () => {
    assert.ok(ctx.opened.pepper && ctx.opened.pepper.length === 32);
    assert.ok(ctx.opened.pepper.every(b => b === 0));
    const passwords = ctx.app.get(password.PasswordService);
    const hash = await passwords.hash(PASSWORD);
    assert.match(hash, /,pv=p1\$/);
    assert.equal(await passwords.verify(hash, PASSWORD), true);
    assert.equal(await passwords.verifyDummy(PASSWORD), false);
  });

  test('login with a sealed signing key issues a session accepted by the guard', async () => {
    const server = ctx.app.getHttpServer();
    ctx.users.hash = await ctx.app.get(password.PasswordService).hash(PASSWORD);
    const bad = await request(server).post('/login').send({ password: 'wrong password!' }).expect(201);
    assert.deepEqual(bad.body, { error: 'bad' });
    const login = await request(server).post('/login').send({ password: PASSWORD }).expect(201);
    assert.equal(typeof login.body.accessToken, 'string');
    assert.equal(typeof login.body.refreshToken, 'string');
    const me = await request(server)
      .get('/me')
      .set('Authorization', `Bearer ${login.body.accessToken}`)
      .expect(200);
    assert.deepEqual(me.body, { sub: 'u1' });
    await request(server).get('/me').expect(401);
  });
}

module.exports = { registerModuleCases };
