import { generateKeyPairSync } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpException,
  Logger,
  Module,
  Post,
  UnauthorizedException,
  UseGuards,
  type INestApplication,
} from '@nestjs/common';
import { MemoryKeyStore } from '@mik3dev/auth-crypto';
import { signJwt } from './index';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { AuthenticationModule } from './authentication.module';
import { AuthenticationClientModule } from './authentication-client.module';
import { AuthenticationService } from './authentication.service';
import { JwtAuthGuard, JwtClientAuthGuard, UseClientAuth } from './guards';
import { CurrentUser, Public, RequireAmr, Roles } from './decorators';
import { fromBearerHeader, fromCookie } from './verification/extractors';
import { MemoryTokenRevocationStore } from './sessions/token-revocation-store';
import type { JwtPayload } from './interfaces';
import { clientOptions, rsaPair, serverOptions, type PemPair } from './__fixtures__/keys';
import { claims, signRaw } from './__fixtures__/tokens';
import { mlDsaSupported } from './__fixtures__/ml-dsa';

@Public()
@Controller()
class IssuerController {
  constructor(private readonly auth: AuthenticationService) {}

  @Get('me')
  @UseGuards(JwtAuthGuard)
  me(@CurrentUser() user: JwtPayload) {
    return user;
  }

  @Get('me/sub')
  @UseGuards(JwtAuthGuard)
  sub(@CurrentUser('sub') sub: string) {
    return { sub };
  }

  @Get('anonymous')
  anonymous(@CurrentUser() user: unknown) {
    return { hasUser: user !== undefined };
  }

  @Post('login')
  login() {
    return this.auth.issueSession('u1', { amr: ['pwd'] });
  }

  @Post('refresh')
  refresh(@Body('refresh_token') refreshToken: unknown) {
    return this.auth.refreshSession(refreshToken);
  }

  @Post('logout')
  @HttpCode(204)
  logout(@Body('refresh_token') refreshToken: unknown) {
    return this.auth.revokeSession(refreshToken);
  }
}

/** An access token from a fresh session. */
const accessToken = async (
  auth: AuthenticationService,
  sub: string,
  claims?: Record<string, unknown>,
) => (await auth.issueSession(sub, { amr: ['pwd'], claims })).accessToken;

@Public()
@Controller()
class ResourceController {
  @Get('orders')
  @UseGuards(JwtClientAuthGuard)
  orders(@CurrentUser('sub') sub: string) {
    return { owner: sub };
  }
}

async function start(module: object, listen = false): Promise<INestApplication> {
  const ref = await Test.createTestingModule({ imports: [module as never] }).compile();
  const app = ref.createNestApplication({ logger: false });
  if (listen) await app.listen(0, '127.0.0.1');
  else await app.init();
  return app;
}

/** A token signed by the issuer's key but not issued by AuthenticationService. */
const foreignSigner = (overrides: Record<string, unknown>, header?: Record<string, unknown>) =>
  signRaw(claims(overrides), { header });

describe('issuer application', () => {
  @Module({
    imports: [AuthenticationModule.register(serverOptions)],
    controllers: [IssuerController],
  })
  class IssuerApp {}

  let app: INestApplication;
  let auth: AuthenticationService;
  beforeAll(async () => {
    app = await start(IssuerApp);
    auth = app.get(AuthenticationService);
  });
  afterAll(() => app.close());

  it('accepts an access token and injects the user', async () => {
    const token = await accessToken(auth, 'u1', { role: 'admin' });
    const res = await request(app.getHttpServer())
      .get('/me')
      .auth(token, { type: 'bearer' })
      .expect(200);
    expect(res.body).toMatchObject({ sub: 'u1', role: 'admin' });
    expect(res.body).not.toHaveProperty('token_use');
  });

  it('CurrentUser(property) returns one claim', async () => {
    const token = await accessToken(auth, 'u1');
    const res = await request(app.getHttpServer())
      .get('/me/sub')
      .auth(token, { type: 'bearer' })
      .expect(200);
    expect(res.body).toEqual({ sub: 'u1' });
  });

  it('CurrentUser returns undefined on unguarded routes', async () => {
    const res = await request(app.getHttpServer()).get('/anonymous').expect(200);
    expect(res.body).toEqual({ hasUser: false });
  });

  it('refresh token as Bearer → 401', async () => {
    const { refreshToken } = await auth.issueSession('u1', { amr: ['pwd'] });
    await request(app.getHttpServer())
      .get('/me')
      .auth(refreshToken, { type: 'bearer' })
      .expect(401);
  });

  it('login → refresh → use new access token', async () => {
    const server = app.getHttpServer();
    const login = await request(server).post('/login').expect(201);
    expect(login.body).toMatchObject({ tokenType: 'Bearer', expiresIn: 900 });
    const refreshed = await request(server)
      .post('/refresh')
      .send({ refresh_token: login.body.refreshToken })
      .expect(201);
    expect(refreshed.body.refreshToken).not.toBe(login.body.refreshToken);
    const me = await request(server)
      .get('/me')
      .auth(refreshed.body.accessToken, { type: 'bearer' })
      .expect(200);
    expect(me.body).toMatchObject({ sub: 'u1', amr: ['pwd'] });
    // The rotated-away token is spent.
    await request(server)
      .post('/refresh')
      .send({ refresh_token: login.body.refreshToken })
      .expect(401);
  });

  it('access token passed to refreshSession → 401', async () => {
    const token = await accessToken(auth, 'u1');
    await request(app.getHttpServer()).post('/refresh').send({ refresh_token: token }).expect(401);
    await expect(auth.refreshSession(token)).rejects.toThrow('Unauthorized');
  });

  it('logout then refresh → 401', async () => {
    const server = app.getHttpServer();
    const login = await request(server).post('/login').expect(201);
    await request(server)
      .post('/logout')
      .send({ refresh_token: login.body.refreshToken })
      .expect(204);
    await request(server)
      .post('/refresh')
      .send({ refresh_token: login.body.refreshToken })
      .expect(401);
    // Logout of garbage is a silent no-op, not an oracle.
    await request(server).post('/logout').send({ refresh_token: 'nope' }).expect(204);
  });

  it.each([
    ['wrong issuer', { iss: 'evil' }],
    ['wrong audience', { aud: 'other-api' }],
  ])('rejects a token with %s', async (_, opts) => {
    const token = await foreignSigner(opts);
    await request(app.getHttpServer()).get('/me').auth(token, { type: 'bearer' }).expect(401);
  });

  it('serves a cacheable JWKS', async () => {
    const res = await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(200);
    expect(res.headers['cache-control']).toBe('public, max-age=300');
    expect(res.body.keys).toHaveLength(1);
  });
});

// RFC 6750 section 3: the header is a MUST, and `Bearer` needs at least one parameter. An error code
// is only for a request that brought a token.
describe('WWW-Authenticate', () => {
  const NO_TOKEN = 'Bearer realm="api"';
  const BAD_TOKEN = 'Bearer realm="api", error="invalid_token"';

  @Controller('challenge')
  class ChallengeController {
    @Get()
    read() {
      return {};
    }

    @Post()
    write() {
      return {};
    }

    @Get('admin')
    @Roles('admin')
    admin() {
      return {};
    }

    @Public()
    @Get('per-route')
    @UseGuards(JwtAuthGuard)
    perRoute() {
      return {};
    }
  }

  let app: INestApplication;
  let auth: AuthenticationService;
  let deny: (response: { header(name: string, value: string): unknown }) => unknown;
  const session = async () => (await auth.issueSession('u1', { amr: ['pwd'] })).accessToken;
  const get = (path = '/challenge') => request(app.getHttpServer()).get(path);

  beforeAll(async () => {
    @Module({
      imports: [
        AuthenticationModule.register({
          ...serverOptions,
          extractors: [
            fromBearerHeader,
            fromCookie('access_token', { csrf: true, allowedOrigins: ['https://app.test'] }),
          ],
          validateUser: (_payload, context) =>
            deny(context.switchToHttp().getResponse()) as boolean,
        }),
      ],
      controllers: [ChallengeController],
    })
    class ChallengeApp {}
    app = await start(ChallengeApp);
    auth = app.get(AuthenticationService);
  });
  beforeEach(() => {
    deny = () => true;
  });
  afterAll(() => app.close());

  it.each(['/challenge', '/challenge/per-route'])('%s: no token gets no error code', async path => {
    const res = await get(path).expect(401);
    expect(res.headers['www-authenticate']).toBe(NO_TOKEN);
    expect(res.body).toMatchObject({ statusCode: 401, message: 'Unauthorized' });
  });

  it.each(['/challenge', '/challenge/per-route'])(
    '%s: a refused token is invalid_token',
    async path => {
      const res = await get(path).auth('not-a-jwt', { type: 'bearer' }).expect(401);
      expect(res.headers['www-authenticate']).toBe(BAD_TOKEN);
      expect(res.body).toMatchObject({ statusCode: 401, message: 'Unauthorized' });
    },
  );

  it('a refused cookie token is invalid_token too', async () => {
    const res = await get().set('Cookie', 'access_token=not-a-jwt').expect(401);
    expect(res.headers['www-authenticate']).toBe(BAD_TOKEN);
  });

  it('validateUser saying no, or throwing its own 401, is invalid_token', async () => {
    const token = await session();
    deny = () => false;
    const refused = await get().auth(token, { type: 'bearer' }).expect(401);
    expect(refused.headers['www-authenticate']).toBe(BAD_TOKEN);
    for (const error of [new UnauthorizedException('banned'), new HttpException('banned', 401)]) {
      deny = () => {
        throw error;
      };
      const thrown = await get().auth(token, { type: 'bearer' }).expect(401);
      expect(thrown.headers['www-authenticate']).toBe(BAD_TOKEN);
    }
  });

  it('keeps a challenge that the app has set itself', async () => {
    const stepUp = 'Bearer error="insufficient_user_authentication", acr_values="mfa"';
    deny = response => {
      response.header('WWW-Authenticate', stepUp);
      return false;
    };
    const res = await get()
      .auth(await session(), { type: 'bearer' })
      .expect(401);
    expect(res.headers['www-authenticate']).toBe(stepUp);
  });

  it('is not sent with a 200, a 403 or a 500', async () => {
    const token = await session();
    const ok = await get().auth(token, { type: 'bearer' }).expect(200);
    const role = await get('/challenge/admin').auth(token, { type: 'bearer' }).expect(403);
    const csrf = await request(app.getHttpServer())
      .post('/challenge')
      .set('Cookie', `access_token=${token}`)
      .expect(403);
    deny = () => {
      throw new Error('user store down');
    };
    const failed = await get().auth(token, { type: 'bearer' }).expect(500);
    for (const res of [ok, role, csrf, failed]) {
      expect(res.headers).not.toHaveProperty('www-authenticate');
    }
  });
});

describe('JWKS route during a key store outage', () => {
  it('the 500 is not cacheable, and the next answer is', async () => {
    const store = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
    const read = vi.spyOn(store, 'getVerificationKeys');
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);

    @Module({
      imports: [
        AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore: store }),
      ],
    })
    class OutageApp {}
    const app = await start(OutageApp);
    try {
      read.mockRejectedValueOnce(new Error('store down'));
      const down = await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(500);
      expect(down.headers['cache-control']).toBe('no-store');
      const up = await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(200);
      expect(up.headers['cache-control']).toBe('public, max-age=300');
    } finally {
      error.mockRestore();
      await app.close();
    }
  });
});

describe('resource server validating via the issuer JWKS', () => {
  // The issuer only signs and serves the JWKS here; one app with both modules is in guards.spec.
  @Module({ imports: [AuthenticationModule.register(serverOptions)] })
  class IssuerApp {}

  let issuer: INestApplication;
  let resource: INestApplication;
  let auth: AuthenticationService;

  beforeAll(async () => {
    issuer = await start(IssuerApp, true);
    auth = issuer.get(AuthenticationService);
    const jwksUrl = `${await issuer.getUrl()}/.well-known/jwks.json`.replace('[::1]', '127.0.0.1');

    @Module({
      imports: [
        AuthenticationClientModule.register({
          jwksUrl,
          allowInsecureJwksUrl: true, // local http test server
          issuer: 'test-issuer',
          audience: 'test-audience',
        }),
      ],
      controllers: [ResourceController],
    })
    class ResourceApp {}
    resource = await start(ResourceApp);
  });
  afterAll(async () => {
    await resource.close();
    await issuer.close();
  });

  it('accepts an access token issued by the issuer', async () => {
    const token = await accessToken(auth, 'u1');
    const res = await request(resource.getHttpServer())
      .get('/orders')
      .auth(token, { type: 'bearer' })
      .expect(200);
    expect(res.body).toEqual({ owner: 'u1' });
  });

  it('rejects a refresh token', async () => {
    const { refreshToken: token } = await auth.issueSession('u1', { amr: ['pwd'] });
    await request(resource.getHttpServer())
      .get('/orders')
      .auth(token, { type: 'bearer' })
      .expect(401);
  });

  it('rejects a token without exp', async () => {
    const token = await foreignSigner({ exp: undefined });
    await request(resource.getHttpServer())
      .get('/orders')
      .auth(token, { type: 'bearer' })
      .expect(401);
  });

  it('rejects tokens with unknown kid without breaking valid ones', async () => {
    const junk = await Promise.all(
      Array.from({ length: 10 }, (_, i) => foreignSigner({ sub: 'x' }, { kid: `random-${i}` })),
    );
    for (const token of junk) {
      await request(resource.getHttpServer())
        .get('/orders')
        .auth(token, { type: 'bearer' })
        .expect(401);
    }
    const valid = await accessToken(auth, 'u1');
    await request(resource.getHttpServer())
      .get('/orders')
      .auth(valid, { type: 'bearer' })
      .expect(200);
  });
});

/** Starts a listening app and counts the requests that hit its JWKS route. */
async function startIssuer(
  module: object,
): Promise<{ app: INestApplication; jwksUrl: string; hits: () => number }> {
  const ref = await Test.createTestingModule({ imports: [module as never] }).compile();
  const app = ref.createNestApplication({ logger: false });
  let hits = 0;
  app.use((req: { path: string }, _res: unknown, next: () => void) => {
    if (req.path === '/.well-known/jwks.json') hits += 1;
    next();
  });
  await app.listen(0, '127.0.0.1');
  const jwksUrl = `${await app.getUrl()}/.well-known/jwks.json`.replace('[::1]', '127.0.0.1');
  return { app, jwksUrl, hits: () => hits };
}

const clientModule = (
  jwksUrl: string,
  algorithms?: ('ES256' | 'RS256' | 'Ed25519' | 'ML-DSA-65')[],
) => {
  @Module({
    imports: [
      AuthenticationClientModule.register({
        jwksUrl,
        allowInsecureJwksUrl: true, // local http test server
        algorithms,
        issuer: 'test-issuer',
        audience: 'test-audience',
      }),
    ],
    controllers: [ResourceController],
  })
  class ResourceApp {}
  return ResourceApp;
};

const get = (app: INestApplication, path: string, token: string) =>
  request(app.getHttpServer()).get(path).auth(token, { type: 'bearer' });

describe('key rotation end to end', () => {
  const GRACE_MS = 60_000;
  let clock = 1_000_000;
  let store: MemoryKeyStore;
  let issuer: INestApplication;
  let resource: INestApplication;
  let auth: AuthenticationService;
  let jwksHits: () => number;

  beforeAll(async () => {
    store = await MemoryKeyStore.generate({ gracePeriodMs: GRACE_MS, now: () => clock });
    @Module({
      imports: [
        AuthenticationModule.register({
          keyStore: store,
          issuer: 'test-issuer',
          audience: 'test-audience',
          accessTokenExpiresIn: '15m',
          refreshTokenExpiresIn: '7d',
        }),
      ],
      controllers: [IssuerController],
    })
    class IssuerApp {}
    const started = await startIssuer(IssuerApp);
    issuer = started.app;
    jwksHits = started.hits;
    auth = issuer.get(AuthenticationService);
    resource = await start(clientModule(started.jwksUrl));
  });
  afterAll(async () => {
    await resource.close();
    await issuer.close();
  });

  const kids = async (): Promise<string[]> => {
    const res = await request(issuer.getHttpServer()).get('/.well-known/jwks.json').expect(200);
    return res.body.keys.map((k: { kid: string }) => k.kid);
  };

  it('rotates without downtime: the client accepts the new key with no new JWKS fetch', async () => {
    const tokenA = await accessToken(auth, 'a');
    await get(resource, '/orders', tokenA).expect(200);
    const fetchedBefore = jwksHits();
    expect(fetchedBefore).toBe(1);

    await store.rotate();
    const tokenB = await accessToken(auth, 'b');
    expect(tokenB.split('.')[0]).not.toBe(tokenA.split('.')[0]); // different kid

    const res = await get(resource, '/orders', tokenB).expect(200);
    expect(res.body).toEqual({ owner: 'b' });
    // Token A (retiring key) still validates on the client's cached set.
    await get(resource, '/orders', tokenA).expect(200);
    expect(jwksHits()).toBe(fetchedBefore);
  });

  it('after gracePeriodMs, token A is rejected by the issuer guard and its kid leaves the JWKS', async () => {
    const tokenA = await accessToken(auth, 'a');
    const kidA = JSON.parse(Buffer.from(tokenA.split('.')[0], 'base64url').toString()).kid;
    await store.rotate();
    expect(await kids()).toContain(kidA);
    await get(issuer, '/me', tokenA).expect(200); // retiring: still accepted

    clock += GRACE_MS + 1;
    await get(issuer, '/me', tokenA).expect(401);
    expect(await kids()).not.toContain(kidA);
    const fresh = await accessToken(auth, 'a');
    await get(issuer, '/me', fresh).expect(200);
  });
});

describe('one active key per algorithm: access tokens and OpenID Connect ID tokens', () => {
  let app: INestApplication;
  let keyStore: MemoryKeyStore;
  const header = (token: string) =>
    JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString()) as Record<string, unknown>;
  const me = (token: string) =>
    request(app.getHttpServer()).get('/me').auth(token, { type: 'bearer' });

  beforeAll(async () => {
    keyStore = await MemoryKeyStore.generate({ alg: ['Ed25519', 'ES256'], gracePeriodMs: 60_000 });
    @Module({
      imports: [AuthenticationModule.register({ ...serverOptions, keys: undefined, keyStore })],
      controllers: [IssuerController],
    })
    class TwoLinesApp {}
    app = await start(TwoLinesApp);
  });
  afterAll(() => app.close());

  it('signs access tokens with the default key only, before and after a rotation', async () => {
    const auth = app.get(AuthenticationService);
    const before = await accessToken(auth, 'u1');
    expect(header(before)).toMatchObject({ alg: 'Ed25519', typ: 'at+jwt' });
    await keyStore.rotate();
    const after = await accessToken(auth, 'u1');
    expect(header(after)).toMatchObject({ alg: 'Ed25519' });
    expect(header(after).kid).not.toBe(header(before).kid);
    await me(before).expect(200);
    await me(after).expect(200);
  });

  it('publishes the ID token key, and no route accepts an ID token', async () => {
    const key = await keyStore.getActiveSigningKey('ES256');
    // The issuer's own audience on purpose: only the header `typ` tells the tokens apart here.
    const { issuer, audience } = serverOptions;
    const idToken = await signJwt(key, { sub: 'u1' }, { issuer, audience, expiresIn: 300, jwtId: 'x' });
    expect(header(idToken)).toEqual({ alg: 'ES256', kid: key.kid, typ: 'JWT' });
    const jwks = await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(200);
    const published = (jwks.body as { keys: { kid: string; alg: string }[] }).keys;
    expect(published).toContainEqual(expect.objectContaining({ kid: key.kid, alg: 'ES256' }));
    await me(idToken).expect(401);
  });
});

describe('typ separation across guards', () => {
  @Module({
    imports: [AuthenticationModule.register(serverOptions)],
    controllers: [IssuerController],
  })
  class IssuerApp {}

  let issuer: INestApplication;
  let resource: INestApplication;
  let auth: AuthenticationService;
  beforeAll(async () => {
    const started = await startIssuer(IssuerApp);
    issuer = started.app;
    auth = issuer.get(AuthenticationService);
    resource = await start(clientModule(started.jwksUrl));
  });
  afterAll(async () => {
    await resource.close();
    await issuer.close();
  });

  it('the client guard rejects a refresh token and refreshSession rejects an access token', async () => {
    const { accessToken: access, refreshToken: refresh } = await auth.issueSession('u1', {
      amr: ['pwd'],
    });
    await get(resource, '/orders', refresh).expect(401);
    await get(resource, '/orders', access).expect(200);
    await request(issuer.getHttpServer())
      .post('/refresh')
      .send({ refresh_token: access })
      .expect(401);
    await request(issuer.getHttpServer())
      .post('/refresh')
      .send({ refresh_token: refresh })
      .expect(201);
  });

  it('refresh token sent as Bearer is 401 on issuer and client routes', async () => {
    const { refreshToken: refresh } = await auth.issueSession('u1', { amr: ['pwd'] });
    await get(issuer, '/me', refresh).expect(401);
    await get(resource, '/orders', refresh).expect(401);
  });

  it('access token from issueSession has header typ at+jwt and a uuid jti', async () => {
    const token = await accessToken(auth, 'u1');
    const [h, p] = token
      .split('.')
      .slice(0, 2)
      .map(part => JSON.parse(Buffer.from(part, 'base64url').toString()));
    expect(h.typ).toBe('at+jwt');
    expect(p.jti).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const res = await get(issuer, '/me', token).expect(200);
    expect(res.body.jti).toBe(p.jti);
  });
});

describe('ES256 and RS256 issuers', () => {
  const ecPair = (): PemPair =>
    generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
  const issuerModule = (pair: PemPair, alg: 'ES256' | 'RS256') => {
    @Module({
      imports: [
        AuthenticationModule.register({
          keys: [{ privateKey: pair.privateKey, alg }],
          issuer: 'test-issuer',
          audience: 'test-audience',
          accessTokenExpiresIn: '15m',
          refreshTokenExpiresIn: '7d',
        }),
      ],
    })
    class App {}
    return App;
  };

  const ec = ecPair();
  const rsa = rsaPair();
  let es: Awaited<ReturnType<typeof startIssuer>>;
  let rs: Awaited<ReturnType<typeof startIssuer>>;
  let clientEs: INestApplication;
  let clientBoth: INestApplication;

  beforeAll(async () => {
    es = await startIssuer(issuerModule(ec, 'ES256'));
    rs = await startIssuer(issuerModule(rsa, 'RS256'));
    clientEs = await start(clientModule(es.jwksUrl, ['ES256']));
    @Module({
      imports: [
        AuthenticationClientModule.register({
          keys: [
            { publicKey: ec.publicKey, alg: 'ES256' },
            { publicKey: rsa.publicKey, alg: 'RS256' },
          ],
          algorithms: ['ES256', 'RS256'],
          issuer: 'test-issuer',
          audience: 'test-audience',
        }),
      ],
      controllers: [ResourceController],
    })
    class BothApp {}
    clientBoth = await start(BothApp);
  });
  afterAll(async () => {
    await clientEs.close();
    await clientBoth.close();
    await es.app.close();
    await rs.app.close();
  });

  it('a client restricted to ES256 accepts ES256 and rejects RS256', async () => {
    const esToken = await accessToken(es.app.get(AuthenticationService), 'u1');
    const rsToken = await accessToken(rs.app.get(AuthenticationService), 'u1');
    await get(clientEs, '/orders', esToken).expect(200);
    await get(clientEs, '/orders', rsToken).expect(401);
  });

  it('a client allowing both algorithms accepts tokens from both issuers', async () => {
    const esToken = await accessToken(es.app.get(AuthenticationService), 'u1');
    const rsToken = await accessToken(rs.app.get(AuthenticationService), 'u2');
    await get(clientBoth, '/orders', esToken).expect(200);
    await get(clientBoth, '/orders', rsToken).expect(200);
  });
});

describe('guarded controller in a feature module that does not import the auth module', () => {
  @Controller('feature')
  class FeatureIssuerController {
    @Get()
    @UseGuards(JwtAuthGuard)
    me(@CurrentUser('sub') sub: string) {
      return { sub };
    }
  }
  @Module({ controllers: [FeatureIssuerController] })
  class IssuerFeatureModule {}

  @Controller('feature')
  class FeatureClientController {
    @Get()
    @UseGuards(JwtClientAuthGuard)
    me(@CurrentUser('sub') sub: string) {
      return { sub };
    }
  }
  @Module({ controllers: [FeatureClientController] })
  class ClientFeatureModule {}

  it('AuthenticationModule: boots, 401 without token, 200 with one', async () => {
    @Module({ imports: [AuthenticationModule.register(serverOptions), IssuerFeatureModule] })
    class AppModule {}
    const app = await start(AppModule);
    try {
      await request(app.getHttpServer()).get('/feature').expect(401);
      const token = await accessToken(app.get(AuthenticationService), 'u1');
      const res = await get(app, '/feature', token).expect(200);
      expect(res.body).toEqual({ sub: 'u1' });
    } finally {
      await app.close();
    }
  });

  it('AuthenticationClientModule: boots, 401 without token, 200 with one', async () => {
    @Module({ imports: [AuthenticationClientModule.register(clientOptions), ClientFeatureModule] })
    class AppModule {}
    const app = await start(AppModule);
    try {
      await request(app.getHttpServer()).get('/feature').expect(401);
      const token = await signRaw(claims());
      const res = await get(app, '/feature', token).expect(200);
      expect(res.body).toEqual({ sub: 'u1' });
    } finally {
      await app.close();
    }
  });
});

describe('one registration per application', () => {
  const issuerReg = (issuer: string) => AuthenticationModule.register({ ...serverOptions, issuer });
  const clientReg = (issuer: string) =>
    AuthenticationClientModule.register({ ...clientOptions, issuer, globalGuard: false });
  const featureWith = (imported: object) => {
    @Module({ imports: [imported as never] })
    class Feature {}
    return Feature;
  };
  const boot = async (...imports: object[]) => {
    @Module({ imports: imports as never[] })
    class AppModule {}
    const app = await start(AppModule);
    await app.close();
  };

  it('two AuthenticationClientModule registrations in feature modules fail boot', async () => {
    await expect(boot(featureWith(clientReg('X')), featureWith(clientReg('Y')))).rejects.toThrow(
      /AuthenticationClientModule is registered more than once/,
    );
  });

  it('two AuthenticationModule registrations fail boot', async () => {
    await expect(boot(featureWith(issuerReg('X')), featureWith(issuerReg('Y')))).rejects.toThrow(
      /AuthenticationModule is registered more than once/,
    );
  });

  it('one issuer plus one client boots, and separate apps in one process each boot', async () => {
    await expect(boot(issuerReg('X'), clientReg('X'))).resolves.toBeUndefined();
    await expect(boot(issuerReg('X'), clientReg('X'))).resolves.toBeUndefined();
  });
});

describe('unreachable jwksUrl', () => {
  it('logs a warning and answers 503, while a request without a usable token is still 401', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    // Port 1 on loopback refuses connections.
    const app = await start(clientModule('http://127.0.0.1:1/.well-known/jwks.json'));
    try {
      const token = await signRaw(claims());
      // The second request falls inside the JWKS cooldown: nothing is fetched, same answer.
      for (let i = 0; i < 2; i++) {
        const res = await get(app, '/orders', token).expect(503);
        expect(res.body).toMatchObject({ statusCode: 503, message: 'Service Unavailable' });
        expect(res.headers).not.toHaveProperty('www-authenticate');
      }
      const refreshes = warn.mock.calls.filter(a => String(a[0]).includes('JWKS refresh failed'));
      expect(refreshes).toHaveLength(1);

      const bare = await request(app.getHttpServer()).get('/orders').expect(401);
      expect(bare.headers['www-authenticate']).toBe('Bearer realm="api"');
      const garbage = await get(app, '/orders', 'a.b.c').expect(401);
      expect(garbage.headers['www-authenticate']).toBe('Bearer realm="api", error="invalid_token"');
    } finally {
      warn.mockRestore();
      await app.close();
    }
  });
});

describe('access-token revocation end to end', () => {
  @Controller()
  class RevokeController {
    constructor(private readonly auth: AuthenticationService) {}

    @Get('me')
    @UseGuards(JwtAuthGuard)
    me(@CurrentUser() user: JwtPayload) {
      return { sub: user.sub };
    }

    @Post('logout-access')
    @HttpCode(204)
    @UseGuards(JwtAuthGuard)
    logout(@CurrentUser() user: JwtPayload) {
      return this.auth.revokeAccessToken(user);
    }
  }

  @Module({
    imports: [
      AuthenticationModule.register({
        ...serverOptions,
        revocationStore: new MemoryTokenRevocationStore(),
      }),
    ],
    controllers: [RevokeController],
  })
  class RevokeApp {}

  let app: INestApplication;
  beforeAll(async () => {
    app = await start(RevokeApp);
  });
  afterAll(() => app.close());

  it('revokeAccessToken(request.user) → same token 401 on next request; a fresh issueSession token still 200', async () => {
    const auth = app.get(AuthenticationService);
    const token = await accessToken(auth, 'u1');
    const other = await accessToken(auth, 'u1');
    const server = app.getHttpServer();
    await request(server).get('/me').auth(token, { type: 'bearer' }).expect(200);
    await request(server).post('/logout-access').auth(token, { type: 'bearer' }).expect(204);
    await request(server).get('/me').auth(token, { type: 'bearer' }).expect(401);
    await request(server).get('/me').auth(other, { type: 'bearer' }).expect(200);
    await request(server)
      .get('/me')
      .auth(await accessToken(auth, 'u1'), { type: 'bearer' })
      .expect(200);
  });
});

describe('issuer and resource server in one app', () => {
  const ORIGIN = 'https://app.test';

  @Controller()
  class MixedController {
    // Closed by the issuer's global guard (Bearer or the `at` cookie).
    @Get('me')
    me(@CurrentUser('sub') sub: string) {
      return { sub };
    }

    @Post('settings')
    settings(@CurrentUser('sub') sub: string) {
      return { sub };
    }

    @Get('secure')
    @RequireAmr('mfa')
    secure(@CurrentUser('sub') sub: string) {
      return { sub };
    }

    @Get('admin')
    @Roles('admin')
    admin(@CurrentUser('sub') sub: string) {
      return { sub };
    }

    // Client tokens: the marker skips the issuer's global guard and runs the resource-server guard.
    @Get('orders')
    @UseClientAuth()
    orders(@CurrentUser('sub') sub: string) {
      return { owner: sub };
    }
  }

  @Module({
    imports: [
      AuthenticationModule.register({
        ...serverOptions,
        extractors: [fromBearerHeader, fromCookie('at', { allowedOrigins: [ORIGIN] })],
      }),
      AuthenticationClientModule.register({ ...clientOptions, globalGuard: false }),
    ],
    controllers: [MixedController],
  })
  class MixedApp {}

  let app: INestApplication;
  let auth: AuthenticationService;
  beforeAll(async () => {
    app = await start(MixedApp);
    auth = app.get(AuthenticationService);
  });
  afterAll(() => app.close());

  it('closes routes by default and accepts a Bearer token', async () => {
    await request(app.getHttpServer()).get('/me').expect(401);
    const token = await accessToken(auth, 'u1');
    await get(app, '/me', token).expect(200, { sub: 'u1' });
  });

  it('a client-token route uses @UseClientAuth()', async () => {
    await request(app.getHttpServer()).get('/orders').expect(401);
    const token = await accessToken(auth, 'u1');
    await get(app, '/orders', token).expect(200, { owner: 'u1' });
  });

  it('cookie flow: safe method passes, POST needs an allowed Origin or same-origin', async () => {
    const server = app.getHttpServer();
    const cookie = `at=${await accessToken(auth, 'u1')}`;
    await request(server).get('/me').set('Cookie', cookie).expect(200);
    await request(server).post('/settings').set('Cookie', cookie).expect(403);
    await request(server)
      .post('/settings')
      .set('Cookie', cookie)
      .set('Origin', 'https://evil.test')
      .expect(403);
    await request(server).post('/settings').set('Cookie', cookie).set('Origin', ORIGIN).expect(201);
    await request(server)
      .post('/settings')
      .set('Cookie', cookie)
      .set('Sec-Fetch-Site', 'same-origin')
      .expect(201);
  });

  it('a Bearer token is never CSRF-checked', async () => {
    const token = await accessToken(auth, 'u1');
    await request(app.getHttpServer())
      .post('/settings')
      .auth(token, { type: 'bearer' })
      .expect(201);
  });

  it('@RequireAmr("mfa"): 403 with amr [pwd], 200 with [pwd, mfa]', async () => {
    const pwd = (await auth.issueSession('u1', { amr: ['pwd'] })).accessToken;
    const mfa = (await auth.issueSession('u1', { amr: ['pwd', 'mfa'] })).accessToken;
    await get(app, '/secure', pwd).expect(403);
    await get(app, '/secure', mfa).expect(200, { sub: 'u1' });
  });

  it('@Roles: 403 without the role, 200 with it', async () => {
    const plain = (await auth.issueSession('u1', { amr: ['pwd'] })).accessToken;
    const admin = (await auth.issueSession('u1', { amr: ['pwd'], roles: ['admin'] })).accessToken;
    await get(app, '/admin', plain).expect(403);
    await get(app, '/admin', admin).expect(200);
  });

  it('both modules with the global guard on fail at init', async () => {
    @Module({
      imports: [
        AuthenticationModule.register(serverOptions),
        AuthenticationClientModule.register(clientOptions),
      ],
    })
    class BothOn {}
    await expect(start(BothOn)).rejects.toThrow(/both install the global guard/);
  });
});

describe.runIf(mlDsaSupported())('ML-DSA-65 issuer', () => {
  let issuer: Awaited<ReturnType<typeof startIssuer>>;
  let clientDefault: INestApplication;
  let clientEd: INestApplication;

  beforeAll(async () => {
    const keyStore = await MemoryKeyStore.generate({ alg: 'ML-DSA-65', gracePeriodMs: 60_000 });
    @Module({
      imports: [
        AuthenticationModule.register({
          keyStore,
          issuer: 'test-issuer',
          audience: 'test-audience',
          accessTokenExpiresIn: '15m',
          refreshTokenExpiresIn: '7d',
        }),
      ],
    })
    class MlDsaIssuerApp {}
    issuer = await startIssuer(MlDsaIssuerApp);
    clientDefault = await start(clientModule(issuer.jwksUrl));
    clientEd = await start(clientModule(issuer.jwksUrl, ['Ed25519']));
  });
  afterAll(async () => {
    await clientDefault.close();
    await clientEd.close();
    await issuer.app.close();
  });

  it('issuer signs ML-DSA-65 and a client validates it over the live JWKS', async () => {
    const token = await accessToken(issuer.app.get(AuthenticationService), 'u1');
    expect(JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString())).toMatchObject({
      alg: 'ML-DSA-65',
    });
    const res = await get(clientDefault, '/orders', token).expect(200);
    expect(res.body).toEqual({ owner: 'u1' });
  });

  it("a client with algorithms ['Ed25519'] rejects the ML-DSA token", async () => {
    const token = await accessToken(issuer.app.get(AuthenticationService), 'u1');
    await get(clientEd, '/orders', token).expect(401);
  });
});
