import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import {
  Controller,
  Get,
  Module,
  UnauthorizedException,
  UseGuards,
  type CanActivate,
  type ExecutionContext,
  type INestApplication,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { AuthenticationModule } from '../authentication.module';
import { AuthenticationClientModule } from '../authentication-client.module';
import { AuthenticationService } from '../authentication.service';
import type { AuthClientModuleOptions } from '../interfaces';
import { JwtAuthGuard, JwtClientAuthGuard, JwtRefreshGuard } from '.';
import { clientOptions, ed25519Pair, serverOptions } from '../__fixtures__/keys';
import { bearer, claims, signRaw } from '../__fixtures__/tokens';

type Request = Record<string, unknown> & { user?: unknown };

const context = (req: Request) =>
  ({ switchToHttp: () => ({ getRequest: () => req }) }) as unknown as ExecutionContext;

/** Runs a guard; resolves to the error it threw, or to the request it authenticated. */
async function run(guard: CanActivate, req: Request): Promise<Request | Error> {
  try {
    expect(await guard.canActivate(context(req))).toBe(true);
    return req;
  } catch (error) {
    return error as Error;
  }
}

const rejected = (outcome: Request | Error) => outcome instanceof UnauthorizedException;
const access = { token_use: 'access' };
const refresh = { token_use: 'refresh' };
const nowSec = () => Math.floor(Date.now() / 1000);

async function guardFrom<T>(dynamicModule: object, guard: new (...args: never[]) => T) {
  const ref = await Test.createTestingModule({ imports: [dynamicModule as never] }).compile();
  return ref.get(guard);
}

const clientGuard = (options: AuthClientModuleOptions = clientOptions) =>
  guardFrom(AuthenticationClientModule.register(options), JwtClientAuthGuard);

const accessGuards = [
  ['JwtAuthGuard', () => guardFrom(AuthenticationModule.register(serverOptions), JwtAuthGuard)],
  ['JwtClientAuthGuard', () => clientGuard()],
] as const;

describe.each(accessGuards)('%s', (_, create) => {
  let guard: CanActivate;
  beforeAll(async () => {
    guard = await create();
  });
  const check = async (token: string) => run(guard, bearer(token));

  it('accepts a valid token and sets request.user to the payload', async () => {
    const outcome = await check(await signRaw(claims({ ...access, role: 'admin' })));
    expect(outcome).not.toBeInstanceOf(Error);
    expect((outcome as Request).user).toMatchObject({ sub: 'u1', role: 'admin' });
  });

  it.each([
    ['without sub', { sub: undefined }],
    ['with an empty sub', { sub: '' }],
    ['with a non-string sub', { sub: 42 }],
    ['without exp', { exp: undefined }],
    ['with a non-numeric exp', { exp: String(nowSec() + 300) }],
  ])('rejects a token %s', async (__, override) => {
    expect(rejected(await check(await signRaw(claims({ ...access, ...override }))))).toBe(true);
  });

  it('rejects a refresh token used as access token', async () => {
    expect(rejected(await check(await signRaw(claims(refresh))))).toBe(true);
  });

  it.each([
    ['issuer', { iss: 'evil' }],
    ['audience', { aud: 'other-api' }],
  ])('rejects a token with the wrong %s', async (__, override) => {
    expect(rejected(await check(await signRaw(claims({ ...access, ...override }))))).toBe(true);
  });

  it('rejects an expired token', async () => {
    const expired = claims({ ...access, iat: nowSec() - 600, exp: nowSec() - 60 });
    expect(rejected(await check(await signRaw(expired)))).toBe(true);
  });

  it('rejects a token signed by another key', async () => {
    const token = await signRaw(claims(access), { privateKey: ed25519Pair().privateKey });
    expect(rejected(await check(token))).toBe(true);
  });

  it('rejects alg "none" with the signature stripped', async () => {
    const token = await signRaw(claims(access), { header: { alg: 'none' } });
    const [h, p] = token.split('.');
    expect(rejected(await check(`${h}.${p}.`))).toBe(true);
  });

  it('rejects a request without token', async () => {
    expect(rejected(await run(guard, { headers: {} }))).toBe(true);
    expect(rejected(await run(guard, {}))).toBe(true);
  });

  it('bearer extractor rejects "Bearer" with no token, "Basic x", two tokens, and a header array', async () => {
    const token = await signRaw(claims(access));
    for (const authorization of [
      'Bearer',
      'Bearer ',
      `Basic ${token}`,
      `Bearer ${token} ${token}`,
      ` Bearer ${token}`,
      [`Bearer ${token}`],
    ]) {
      expect(rejected(await run(guard, { headers: { authorization } }))).toBe(true);
    }
  });

  it('bearer scheme is case-insensitive', async () => {
    const token = await signRaw(claims(access));
    const outcome = await run(guard, { headers: { authorization: `bEaReR ${token}` } });
    expect(outcome).not.toBeInstanceOf(Error);
  });

  it('failure is UnauthorizedException with message "Unauthorized" and no jose details', async () => {
    for (const token of [
      await signRaw(claims({ ...access, iss: 'evil' })),
      await signRaw(claims({ ...access, exp: nowSec() - 60 })),
      'not.a.jwt',
    ]) {
      const error = (await check(token)) as UnauthorizedException;
      expect(error).toBeInstanceOf(UnauthorizedException);
      expect(error.message).toBe('Unauthorized');
      expect(error.cause).toBeUndefined();
      expect(JSON.stringify(error.getResponse())).not.toMatch(/iss|exp|claim|jose|JWT/i);
    }
  });
});

describe('JwtRefreshGuard', () => {
  let guard: JwtRefreshGuard;
  beforeAll(async () => {
    guard = await guardFrom(AuthenticationModule.register(serverOptions), JwtRefreshGuard);
  });
  const check = (body: unknown, headers: object = {}) => run(guard, { headers, body });

  it('reads the token from the refresh_token body field', async () => {
    const outcome = await check({ refresh_token: await signRaw(claims(refresh)) });
    expect((outcome as Request).user).toMatchObject({ sub: 'u1', token_use: 'refresh' });
  });

  it('refresh guard reads only body.refresh_token', async () => {
    const token = await signRaw(claims(refresh));
    expect(rejected(await check({}, bearer(token).headers))).toBe(true);
    expect(rejected(await check({ token }))).toBe(true);
    expect(rejected(await check(undefined))).toBe(true);
    expect(rejected(await check({ refresh_token: [token] }))).toBe(true);
    expect(rejected(await check({ refresh_token: '' }))).toBe(true);
  });

  it('rejects a token without exp', async () => {
    const token = await signRaw(claims({ ...refresh, exp: undefined }));
    expect(rejected(await check({ refresh_token: token }))).toBe(true);
  });

  it.each([
    ['an access token', access],
    ['a token without token_use', {}],
  ])('rejects %s', async (_, use) => {
    expect(rejected(await check({ refresh_token: await signRaw(claims(use)) }))).toBe(true);
  });
});

describe('token_use rules', () => {
  it('JwtAuthGuard (own issuer) requires token_use=access', async () => {
    const guard = await guardFrom(AuthenticationModule.register(serverOptions), JwtAuthGuard);
    expect(rejected(await run(guard, bearer(await signRaw(claims()))))).toBe(true);
  });

  it('JwtClientAuthGuard rejects tokens without token_use by default (0.x refresh tokens)', async () => {
    const guard = await clientGuard();
    expect(rejected(await run(guard, bearer(await signRaw(claims()))))).toBe(true);
  });

  it('JwtClientAuthGuard accepts tokens without token_use when allowMissingTokenUse is set', async () => {
    const guard = await clientGuard({ ...clientOptions, allowMissingTokenUse: true });
    expect(await run(guard, bearer(await signRaw(claims())))).not.toBeInstanceOf(Error);
    expect(rejected(await run(guard, bearer(await signRaw(claims(refresh)))))).toBe(true);
  });

  it('client with local keys { publicKey, kid: "provider-kid-1" } accepts a token whose header kid is provider-kid-1, and rejects kid "other"', async () => {
    const guard = await clientGuard({
      ...clientOptions,
      keys: [{ publicKey: clientOptions.keys?.[0]?.publicKey as string, kid: 'provider-kid-1' }],
    });
    const token = (kid: string) => signRaw(claims(access), { header: { kid } });
    expect(await run(guard, bearer(await token('provider-kid-1')))).not.toBeInstanceOf(Error);
    expect(rejected(await run(guard, bearer(await token('other'))))).toBe(true);
  });

  it('JwtClientAuthGuard honours algorithms', async () => {
    const guard = await clientGuard({ ...clientOptions, algorithms: ['ES256'] });
    expect(rejected(await run(guard, bearer(await signRaw(claims(access)))))).toBe(true);
  });
});

describe('issuer and client modules in one app', () => {
  // Same iss/aud on both sides: only the keys tell the two token sources apart.
  const clientPair = ed25519Pair();

  @Controller()
  class BothController {
    @Get('issuer')
    @UseGuards(JwtAuthGuard)
    issuer() {
      return { ok: true };
    }

    @Get('client')
    @UseGuards(JwtClientAuthGuard)
    client() {
      return { ok: true };
    }
  }

  @Module({
    imports: [
      AuthenticationModule.register(serverOptions),
      AuthenticationClientModule.register({
        ...clientOptions,
        keys: [{ publicKey: clientPair.publicKey }],
      }),
    ],
    controllers: [BothController],
  })
  class BothApp {}

  let app: INestApplication;
  beforeAll(async () => {
    const ref = await Test.createTestingModule({ imports: [BothApp] }).compile();
    app = ref.createNestApplication({ logger: false });
    await app.init();
  });
  afterAll(() => app.close());

  const call = (path: string, token: string) =>
    request(app.getHttpServer()).get(path).auth(token, { type: 'bearer' });

  it("JwtAuthGuard validates with issuer keys, JwtClientAuthGuard with client keys, neither accepts the other's foreign token", async () => {
    const issued = await app.get(AuthenticationService).signAccessToken({ sub: 'u1' });
    const foreign = await signRaw(claims(access), { privateKey: clientPair.privateKey });

    await call('/issuer', issued).expect(200);
    await call('/client', foreign).expect(200);
    await call('/client', issued).expect(401);
    await call('/issuer', foreign).expect(401);
  });
});
