import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Controller, Get, Module, Post, UseGuards, type INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { JwtService } from '@nestjs/jwt';
import request from 'supertest';
import { AuthenticationModule } from './authentication.module';
import { AuthenticationClientModule } from './authentication-client.module';
import { AuthenticationService } from './authentication.service';
import { JwtAuthGuard, JwtClientAuthGuard, JwtRefreshGuard } from './guards';
import { GetUser } from './decorators';
import type { JwtPayload } from './interfaces';
import { serverOptions } from './__fixtures__/keys';

@Controller()
class IssuerController {
  constructor(private readonly auth: AuthenticationService) {}

  @Get('me')
  @UseGuards(JwtAuthGuard)
  me(@GetUser() user: JwtPayload) {
    return user;
  }

  @Get('me/sub')
  @UseGuards(JwtAuthGuard)
  sub(@GetUser('sub') sub: string) {
    return { sub };
  }

  @Get('anonymous')
  anonymous(@GetUser() user: unknown) {
    return { hasUser: user !== undefined };
  }

  @Post('refresh')
  @UseGuards(JwtRefreshGuard)
  async refresh(@GetUser('sub') sub: string) {
    return { access_token: await this.auth.signAccessToken({ sub }) };
  }
}

@Controller()
class ResourceController {
  @Get('orders')
  @UseGuards(JwtClientAuthGuard)
  orders(@GetUser('sub') sub: string) {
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

const foreignSigner = (claims: object, opts: object = {}) =>
  new JwtService({ privateKey: serverOptions.privateKey }).signAsync(claims, {
    algorithm: 'RS256',
    issuer: 'test-issuer',
    audience: 'test-audience',
    ...opts,
  });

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
    const token = await auth.signAccessToken({ sub: 'u1', role: 'admin' });
    const res = await request(app.getHttpServer())
      .get('/me')
      .auth(token, { type: 'bearer' })
      .expect(200);
    expect(res.body).toMatchObject({ sub: 'u1', role: 'admin', token_use: 'access' });
  });

  it('GetUser(property) returns one claim', async () => {
    const token = await auth.signAccessToken({ sub: 'u1' });
    const res = await request(app.getHttpServer())
      .get('/me/sub')
      .auth(token, { type: 'bearer' })
      .expect(200);
    expect(res.body).toEqual({ sub: 'u1' });
  });

  it('GetUser returns undefined on unguarded routes', async () => {
    const res = await request(app.getHttpServer()).get('/anonymous').expect(200);
    expect(res.body).toEqual({ hasUser: false });
  });

  it('rejects a refresh token on an access route', async () => {
    const token = await auth.signRefreshToken({ sub: 'u1' });
    await request(app.getHttpServer()).get('/me').auth(token, { type: 'bearer' }).expect(401);
  });

  it('exchanges a refresh token from the refresh_token body field', async () => {
    const token = await auth.signRefreshToken({ sub: 'u1' });
    const res = await request(app.getHttpServer())
      .post('/refresh')
      .send({ refresh_token: token })
      .expect(201);
    expect(typeof res.body.access_token).toBe('string');
  });

  it('rejects an access token on the refresh route', async () => {
    const token = await auth.signAccessToken({ sub: 'u1' });
    await request(app.getHttpServer()).post('/refresh').send({ refresh_token: token }).expect(401);
  });

  it.each([
    ['wrong issuer', { issuer: 'evil' }],
    ['wrong audience', { audience: 'other-api' }],
  ])('rejects a token with %s', async (_, opts) => {
    const token = await foreignSigner(
      { sub: 'u1', token_use: 'access' },
      { expiresIn: '5m', ...opts },
    );
    await request(app.getHttpServer()).get('/me').auth(token, { type: 'bearer' }).expect(401);
  });

  it('serves a cacheable JWKS', async () => {
    const res = await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(200);
    expect(res.headers['cache-control']).toBe('public, max-age=300');
    expect(res.body.keys).toHaveLength(1);
  });
});

describe('resource server validating via the issuer JWKS', () => {
  // Passport strategies are process-global and both modules register 'jwt'
  // (renamed in phase 2), so the issuer here only signs and serves the JWKS.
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
    const token = await auth.signAccessToken({ sub: 'u1' });
    const res = await request(resource.getHttpServer())
      .get('/orders')
      .auth(token, { type: 'bearer' })
      .expect(200);
    expect(res.body).toEqual({ owner: 'u1' });
  });

  it('rejects a refresh token', async () => {
    const token = await auth.signRefreshToken({ sub: 'u1' });
    await request(resource.getHttpServer())
      .get('/orders')
      .auth(token, { type: 'bearer' })
      .expect(401);
  });

  it('rejects a token without exp', async () => {
    const token = await foreignSigner({ sub: 'u1' });
    await request(resource.getHttpServer())
      .get('/orders')
      .auth(token, { type: 'bearer' })
      .expect(401);
  });

  it('rejects tokens with unknown kid without breaking valid ones', async () => {
    const junk = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        foreignSigner({ sub: 'x' }, { expiresIn: '5m', keyid: `random-${i}` }),
      ),
    );
    for (const token of junk) {
      await request(resource.getHttpServer())
        .get('/orders')
        .auth(token, { type: 'bearer' })
        .expect(401);
    }
    const valid = await auth.signAccessToken({ sub: 'u1' });
    await request(resource.getHttpServer())
      .get('/orders')
      .auth(valid, { type: 'bearer' })
      .expect(200);
  });
});
