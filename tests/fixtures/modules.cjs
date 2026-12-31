'use strict';
// Shared compat fixture for the /envelope and /password subpaths. Nest and the library namespaces
// are passed in so each consumer uses its own Nest copy and its own module format.
// Mirrors packages/nestjs-auth/src/modules.integration.spec.ts (sealed signing key + pepper).
const assert = require('node:assert/strict');
const { generateKeyPairSync, randomBytes } = require('node:crypto');

const SIGNING_CONTEXT = 'boot:signing-key:main';
const PEPPER_CONTEXT = 'boot:password-pepper:p1';
const PASSWORD = 'correct horse battery staple';
// Smallest allowed argon2id cost: keeps the run fast.
const FAST = { memoryKiB: 19456, passes: 2 };
// The app hashes one pass stronger, so a FAST hash exercises the verifyAndRehash newHash path.
const APP_HASHER = { memoryKiB: 19456, passes: 3 };

async function sealSecrets(rawEnvelope) {
  // Generated per run: never commit key material.
  const kek = { id: 'k1', mode: 'aes-kw', key: rawEnvelope.generateKek('aes-kw').key, current: true };
  const { privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const standalone = rawEnvelope.createEnvelope({ keks: [kek] });
  const pepper = randomBytes(32);
  return {
    kek,
    pepper,
    sealedPem: await standalone.seal(privateKey, SIGNING_CONTEXT),
    sealedPepper: await standalone.seal(pepper, PEPPER_CONTEXT),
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
  const { kek, pepper, sealedPem, sealedPepper } = await sealSecrets(rawEnvelope);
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
          return { hasher: { ...APP_HASHER, peppers: [{ id: 'p1', secret: opened.pepper, current: true }] } };
        },
      }),
      auth.AuthenticationModule.registerAsync({
        inject: [envelope.ENVELOPE],
        useFactory: async env => {
          const key = await env.open(sealedPem, SIGNING_CONTEXT);
          try {
            return {
              keyStore: await auth.StaticKeyStore.create([{ privateKey: key }]),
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
  return { app, users, opened, pepper };
}

function registerModuleCases(
  { test, before, after },
  { nest, auth, envelope, password, rawEnvelope, rawPassword, request },
) {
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

  test('a login with a weaker hash stores the newHash; the next login uses it', async () => {
    const server = ctx.app.getHttpServer();
    const weak = await rawPassword
      .createPasswordHasher({ ...FAST, peppers: [{ id: 'p1', secret: ctx.pepper, current: true }] })
      .hash(PASSWORD);
    assert.match(weak, /,t=2,/);
    ctx.users.hash = weak;
    await request(server).post('/login').send({ password: 'wrong password!' }).expect(201);
    assert.equal(ctx.users.hash, weak);
    await request(server).post('/login').send({ password: PASSWORD }).expect(201);
    const stored = ctx.users.hash;
    assert.notEqual(stored, weak);
    assert.match(stored, /,t=3,.*pv=p1\$/);
    assert.equal(ctx.app.get(password.PasswordService).needsRehash(stored), false);
    const again = await request(server).post('/login').send({ password: PASSWORD }).expect(201);
    assert.equal(typeof again.body.accessToken, 'string');
    assert.equal(ctx.users.hash, stored);
  });
}

/** Boots a root module importing `imports`; resolves the app (caller closes) or rejects. */
async function bootWith(nest, imports) {
  class Root {}
  nest.common.Module({ imports })(Root);
  const app = await nest.core.NestFactory.create(Root, { logger: false, abortOnError: false });
  try {
    await app.init();
  } catch (error) {
    await app.close().catch(() => {});
    throw error;
  }
  return app;
}

/** registerAsync with imports + inject, double registration, and zeroing when boot fails. */
function registerModuleEdgeCases({ test }, { nest, envelope, password, rawEnvelope }) {
  const kekBytes = () => Buffer.from(rawEnvelope.generateKek('aes-kw').key, 'base64url');

  test('registerAsync resolves imports + inject from a config module', async () => {
    const CONFIG = Symbol('CONFIG');
    const key = kekBytes();
    const pepper = randomBytes(32);
    class ConfigModule {}
    nest.common.Module({
      providers: [{ provide: CONFIG, useValue: { key, pepper, minLength: 20 } }],
      exports: [CONFIG],
    })(ConfigModule);
    let calls = 0;
    const app = await bootWith(nest, [
      envelope.EnvelopeModule.registerAsync({
        imports: [ConfigModule],
        inject: [CONFIG],
        useFactory: c => {
          calls += 1;
          return { keks: [{ id: 'k1', mode: 'aes-kw', key: c.key, current: true }] };
        },
      }),
      password.PasswordModule.registerAsync({
        imports: [ConfigModule],
        inject: [CONFIG],
        useFactory: async c => {
          calls += 1;
          return {
            hasher: { ...FAST, peppers: [{ id: 'p1', secret: c.pepper, current: true }] },
            policy: { minLength: c.minLength },
          };
        },
      }),
    ]);
    try {
      assert.equal(calls, 2);
      const env = app.get(envelope.ENVELOPE);
      assert.equal((await env.open(await env.seal('v', 'compat:cfg'), 'compat:cfg')).toString(), 'v');
      const passwords = app.get(password.PasswordService);
      assert.deepEqual((await passwords.check('nineteen characters')).problems, ['too_short']);
      assert.ok(key.every(b => b === 0));
      assert.ok(pepper.every(b => b === 0));
    } finally {
      await app.close();
    }
  });

  test('registering EnvelopeModule or PasswordModule twice fails boot', async () => {
    const kek = () => ({ id: 'k1', mode: 'aes-kw', key: rawEnvelope.generateKek('aes-kw').key, current: true });
    for (const [name, make] of [
      ['EnvelopeModule', () => envelope.EnvelopeModule.register({ keks: [kek()] })],
      ['PasswordModule', () => password.PasswordModule.register({ hasher: FAST })],
    ]) {
      class Feature {}
      nest.common.Module({ imports: [make()] })(Feature);
      await assert.rejects(bootWith(nest, [make(), Feature]), {
        message: `${name} is registered more than once in this application; register it once (it is global)`,
      });
    }
  });

  test('deep-hash module ids do not hide a second registration', async () => {
    const make = () => password.PasswordModule.registerAsync({ useFactory: () => ({ hasher: FAST }) });
    class Feature {}
    nest.common.Module({ imports: [make()] })(Feature);
    class Root {}
    nest.common.Module({ imports: [make(), Feature] })(Root);
    const app = await nest.core.NestFactory.create(Root, {
      logger: false,
      abortOnError: false,
      moduleIdGeneratorAlgorithm: 'deep-hash',
    }).catch(error => error);
    if (!(app instanceof Error)) await app.close();
    assert.match(String(app.message), /^PasswordModule is registered more than once/);
  });

  test('registerAsync zeroes the factory result when boot fails', async () => {
    const key = kekBytes();
    await assert.rejects(
      bootWith(nest, [
        envelope.EnvelopeModule.registerAsync({
          useFactory: () => ({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }], extra: 1 }),
        }),
      ]),
      { message: 'invalid envelope options' },
    );
    assert.ok(key.every(b => b === 0));
    const secret = randomBytes(32);
    await assert.rejects(
      bootWith(nest, [
        password.PasswordModule.registerAsync({
          useFactory: () => ({ hasher: { memoryKiB: 1, peppers: [{ id: 'p1', secret, current: true }] } }),
        }),
      ]),
      { message: 'invalid password hasher options' },
    );
    assert.ok(secret.every(b => b === 0));
  });
}

module.exports = { registerModuleCases, registerModuleEdgeCases };
