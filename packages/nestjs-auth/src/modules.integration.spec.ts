import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  Controller,
  Get,
  Injectable,
  Module,
  Post,
  Body,
  Logger,
  type LoggerService,
  type INestApplication,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { EnvelopeError, createEnvelope, generateKek } from '@mik3dev/auth-envelope';
import { createPasswordHasher } from '@mik3dev/auth-password';
import { argon2Supported } from './__fixtures__/argon2';
import { envelopeSupported } from './__fixtures__/envelope';
import { ed25519Pair } from './__fixtures__/keys';
import { AuthenticationModule } from './authentication.module';
import { AuthenticationService } from './authentication.service';
import { CurrentUser, Public } from './decorators';
import { ENVELOPE, EnvelopeModule, type Envelope, type KekInput } from './envelope';
import { PasswordModule, PasswordService } from './password';
import type { JwtPayload } from './interfaces';

const SIGNING_CONTEXT = 'boot:signing-key:main';
const PEPPER_CONTEXT = 'boot:password-pepper:p1';
const PASSWORD = 'correct horse battery staple';
const FAST = { memoryKiB: 19456, passes: 2 } as const;

/** In-memory user store; the hash is set up by the test. */
@Injectable()
class Users {
  hash = '';
}

@Controller()
class AuthController {
  constructor(
    private readonly passwords: PasswordService,
    private readonly auth: AuthenticationService,
    private readonly users: Users,
  ) {}

  @Public()
  @Post('login')
  async login(@Body('password') password: unknown) {
    if (typeof password !== 'string') return { error: 'bad' };
    const result = await this.passwords.verifyAndRehash(this.users.hash, password);
    if (!result.ok) return { error: 'bad' };
    // The rehash path: persist the upgraded hash.
    if (result.newHash !== undefined) this.users.hash = result.newHash;
    return this.auth.issueSession('u1', { amr: ['pwd'] });
  }

  @Get('me')
  me(@CurrentUser() user: JwtPayload) {
    return { sub: user.sub };
  }
}

const kek = (): KekInput => ({
  id: 'k1',
  mode: 'aes-kw',
  key: generateKek('aes-kw').key,
  current: true,
});

/** Seals with the same KEK the app will use (standalone envelope, no Nest). */
const sealWith = (k: KekInput, plaintext: string | Uint8Array, context: string) =>
  createEnvelope({ keks: [k] }).seal(plaintext, context);

interface Wiring {
  signingContext?: string;
  /** Collects the opened pepper buffer so a test can check it was zeroed. */
  onPepper?: (b: Buffer) => void;
  /** argon2id passes of the app's hasher (default FAST). */
  passes?: number;
}

function appModule(k: KekInput, sealedPem: string, sealedPepper: string, w: Wiring = {}) {
  @Module({
    imports: [
      EnvelopeModule.register({ keks: [k] }),
      PasswordModule.registerAsync({
        inject: [ENVELOPE],
        useFactory: async (envelope: Envelope) => {
          const opened = await envelope.open(sealedPepper, PEPPER_CONTEXT);
          w.onPepper?.(opened);
          // Return the opened pepper; the module zeroes it after the hasher copies it.
          return {
            hasher: {
              ...FAST,
              passes: w.passes ?? FAST.passes,
              peppers: [{ id: 'p1', secret: opened, current: true }],
            },
          };
        },
      }),
      AuthenticationModule.registerAsync({
        inject: [ENVELOPE],
        useFactory: async (envelope: Envelope) => {
          const key = await envelope.open(sealedPem, w.signingContext ?? SIGNING_CONTEXT);
          try {
            return {
              keys: [{ privateKey: key.toString('utf8') }],
              issuer: 'test-issuer',
              audience: 'test-audience',
              accessTokenExpiresIn: '15m',
              refreshTokenExpiresIn: '7d',
            };
          } finally {
            key.fill(0);
          }
        },
      }),
    ],
    controllers: [AuthController],
    providers: [Users],
  })
  class App {}
  return App;
}

async function boot(module: object, logger?: LoggerService): Promise<INestApplication> {
  const builder = Test.createTestingModule({ imports: [module as never] });
  if (logger) builder.setLogger(logger);
  const ref = await builder.compile();
  const app = ref.createNestApplication({ logger: logger ?? false });
  await app.init();
  return app;
}

describe.skipIf(!envelopeSupported() || !argon2Supported())(
  'EnvelopeModule + PasswordModule + AuthenticationModule',
  () => {
    const apps: INestApplication[] = [];
    afterEach(async () => {
      vi.restoreAllMocks();
      // Restore Nest's default static logger (the failure test installs a capturing one).
      Logger.overrideLogger(true);
      await Promise.all(apps.splice(0).map(a => a.close()));
    });

    it('opens a sealed pepper and signing key at boot; login issues a session', async () => {
      const k = kek();
      const pem = ed25519Pair().privateKey;
      const sealedPem = await sealWith(k, pem, SIGNING_CONTEXT);
      const pepper = randomBytes(32);
      const pepperCopy = Buffer.from(pepper);
      const sealedPepper = await sealWith(k, pepper, PEPPER_CONTEXT);
      let opened: Buffer | undefined;
      const app = await boot(appModule(k, sealedPem, sealedPepper, { onPepper: b => (opened = b) }));
      apps.push(app);

      // The module zeroed the opened pepper after the hasher copied it.
      expect(opened).toBeDefined();
      expect(opened!.every(b => b === 0)).toBe(true);

      const passwords = app.get(PasswordService);
      const hash = await passwords.hash(PASSWORD);
      expect(hash).toContain(',pv=p1$');
      // Zeroing came after the copy: an independent hasher with the real pepper verifies it.
      const reference = createPasswordHasher({
        ...FAST,
        peppers: [{ id: 'p1', secret: pepperCopy, current: true }],
      });
      expect(await reference.verify(hash, PASSWORD)).toBe(true);
      app.get(Users).hash = hash;

      const http = app.getHttpServer();
      const bad = await request(http).post('/login').send({ password: 'wrong password!' });
      expect(bad.status).toBe(201);
      expect(bad.body).toEqual({ error: 'bad' });

      const login = await request(http).post('/login').send({ password: PASSWORD }).expect(201);
      expect(typeof login.body.accessToken).toBe('string');
      expect(typeof login.body.refreshToken).toBe('string');

      const me = await request(http)
        .get('/me')
        .auth(login.body.accessToken as string, { type: 'bearer' })
        .expect(200);
      expect(me.body).toEqual({ sub: 'u1' });
      await request(http).get('/me').expect(401);
    });

    it('login with a hash made with weaker params stores the newHash; the next login uses it', async () => {
      const k = kek();
      const sealedPem = await sealWith(k, ed25519Pair().privateKey, SIGNING_CONTEXT);
      const pepper = randomBytes(32);
      const pepperCopy = Buffer.from(pepper);
      const sealedPepper = await sealWith(k, pepper, PEPPER_CONTEXT);
      const app = await boot(appModule(k, sealedPem, sealedPepper, { passes: 3 }));
      apps.push(app);
      const weak = await createPasswordHasher({
        ...FAST,
        peppers: [{ id: 'p1', secret: pepperCopy, current: true }],
      }).hash(PASSWORD);
      expect(weak).toContain(',t=2,');
      const users = app.get(Users);
      users.hash = weak;
      const passwords = app.get(PasswordService);
      expect(passwords.needsRehash(weak)).toBe(true);

      const http = app.getHttpServer();
      // A failed login never rehashes.
      await request(http).post('/login').send({ password: 'wrong password!' }).expect(201);
      expect(users.hash).toBe(weak);

      await request(http).post('/login').send({ password: PASSWORD }).expect(201);
      const stored = users.hash;
      expect(stored).not.toBe(weak);
      expect(stored).toContain(',t=3,');
      expect(stored).toContain(',pv=p1$');
      expect(passwords.needsRehash(stored)).toBe(false);

      const again = await request(http).post('/login').send({ password: PASSWORD }).expect(201);
      expect(typeof again.body.accessToken).toBe('string');
      // Current params: no further rehash.
      expect(users.hash).toBe(stored);
    });

    it('inject: [ENVELOPE] without EnvelopeModule fails boot', async () => {
      @Module({
        imports: [
          PasswordModule.registerAsync({
            inject: [ENVELOPE],
            useFactory: () => ({ hasher: FAST }),
          }),
        ],
      })
      class NoEnvelope {}
      await expect(boot(NoEnvelope)).rejects.toThrow(/ENVELOPE|resolve dependencies/);
    });

    it('a signing key opened with the wrong context fails boot without logging key material', async () => {
      const k = kek();
      const pem = ed25519Pair().privateKey;
      const body = pem.split('\n')[1]!;
      expect(body.length).toBeGreaterThan(10);
      const sealedPem = await sealWith(k, pem, SIGNING_CONTEXT);
      const sealedPepper = await sealWith(k, randomBytes(32), PEPPER_CONTEXT);

      const out: string[] = [];
      const record = (...args: unknown[]) => void out.push(args.map(String).join(' '));
      vi.spyOn(console, 'error').mockImplementation(record);
      vi.spyOn(console, 'warn').mockImplementation(record);
      vi.spyOn(console, 'log').mockImplementation(record);
      vi.spyOn(process.stdout, 'write').mockImplementation(((c: unknown) => {
        record(c);
        return true;
      }) as never);
      vi.spyOn(process.stderr, 'write').mockImplementation(((c: unknown) => {
        record(c);
        return true;
      }) as never);

      const module = appModule(k, sealedPem, sealedPepper, { signingContext: 'signing-key:other' });
      const logger: LoggerService = Object.fromEntries(
        ['log', 'error', 'warn', 'debug', 'verbose', 'fatal'].map(m => [
          m,
          (...args: unknown[]) =>
            record(...args.map(a => (a instanceof Error ? `${a.message}\n${a.stack}` : a))),
        ]),
      ) as unknown as LoggerService;
      const failure = await boot(module, logger).then(
        a => {
          apps.push(a);
          return undefined;
        },
        (e: unknown) => e,
      );
      vi.restoreAllMocks();

      expect(failure).toBeInstanceOf(EnvelopeError);
      expect((failure as Error).message).toBe('envelope open failed');
      const text = [...out, String((failure as Error).stack), (failure as Error).message].join('\n');
      expect(text).not.toContain('-----BEGIN');
      expect(text).not.toContain(body);
    });
  },
);

