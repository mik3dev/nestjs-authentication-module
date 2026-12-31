import { afterAll, beforeAll, describe, it, expect, vi } from 'vitest';
import {
  Controller,
  Get,
  ForbiddenException,
  ImATeapotException,
  Logger,
  Module,
  ServiceUnavailableException,
  UnauthorizedException,
  UseGuards,
  type CanActivate,
  type ExecutionContext,
  type INestApplication,
} from '@nestjs/common';
import { StaticKeyStore, keyStoreResolver, type KeyResolver, type KeyStore } from '@mik3dev/auth-crypto';
import { Test } from '@nestjs/testing';
import { WsException } from '@nestjs/websockets';
import request from 'supertest';
import { AuthenticationModule } from '../authentication.module';
import { AuthenticationClientModule } from '../authentication-client.module';
import { AuthenticationService } from '../authentication.service';
import type { AuthClientModuleOptions } from '../interfaces';
import {
  MemoryTokenRevocationStore,
  type TokenRevocationStore,
} from '../sessions/token-revocation-store';
import { JwtAuthGuard, JwtClientAuthGuard } from '.';
import { readUser } from './context';
import { UseClientAuth, UseIssuerAuth } from './use-auth.decorators';
import { Public, Roles } from '../decorators';
import { AUTH_CLIENT_OPTIONS, AUTH_MODULE_OPTIONS } from '../tokens';
import { TokenVerifier } from '../verification/token-verifier';
import { fromBearerHeader, fromCookie } from '../verification/extractors';
import {
  NoMeta,
  globalGuard,
  guardFrom,
  noop,
  type Request,
  type StubTarget,
} from '../__fixtures__/guards';
import { clientOptions, ed25519Pair, serverOptions, testPair } from '../__fixtures__/keys';
import { bearer, claims, signRaw } from '../__fixtures__/tokens';

const context = (req: Request, target: StubTarget = {}) =>
  ({
    getType: () => 'http',
    getHandler: () => target.handler ?? noop,
    getClass: () => target.cls ?? NoMeta,
    switchToHttp: () => ({ getRequest: () => req, getResponse: () => undefined }),
  }) as unknown as ExecutionContext;

const wsContext = (
  client: Record<string, unknown>,
  target: StubTarget = {},
  payload: unknown = {},
) =>
  ({
    getType: () => 'ws',
    getHandler: () => target.handler ?? noop,
    getClass: () => target.cls ?? NoMeta,
    switchToWs: () => ({ getClient: () => client, getData: () => payload }),
  }) as unknown as ExecutionContext;

const rpcContext = (target: StubTarget = {}) =>
  ({
    getType: () => 'rpc',
    getHandler: () => target.handler ?? noop,
    getClass: () => target.cls ?? NoMeta,
  }) as unknown as ExecutionContext;

/** Runs a guard; resolves to the error it threw, or to the request it authenticated. */
async function run(
  guard: CanActivate,
  req: Request,
  target: StubTarget = {},
): Promise<Request | Error> {
  try {
    expect(await guard.canActivate(context(req, target))).toBe(true);
    return req;
  } catch (error) {
    return error as Error;
  }
}

const rejected = (outcome: Request | Error) => outcome instanceof UnauthorizedException;
/** A JWT typed as a refresh token, as some issuers sign them: never an access token. */
const asRefresh = { header: { typ: 'refresh+jwt' } };
const nowSec = () => Math.floor(Date.now() / 1000);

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
    const outcome = await check(await signRaw(claims({ role: 'admin' })));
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
    expect(rejected(await check(await signRaw(claims(override))))).toBe(true);
  });

  it('rejects a refresh token used as access token', async () => {
    expect(rejected(await check(await signRaw(claims(), asRefresh)))).toBe(true);
  });

  it.each([
    ['issuer', { iss: 'evil' }],
    ['audience', { aud: 'other-api' }],
  ])('rejects a token with the wrong %s', async (__, override) => {
    expect(rejected(await check(await signRaw(claims(override))))).toBe(true);
  });

  it('rejects an expired token', async () => {
    const expired = claims({ iat: nowSec() - 600, exp: nowSec() - 60 });
    expect(rejected(await check(await signRaw(expired)))).toBe(true);
  });

  it('rejects a token signed by another key', async () => {
    const token = await signRaw(claims(), { privateKey: ed25519Pair().privateKey });
    expect(rejected(await check(token))).toBe(true);
  });

  it('rejects alg "none" with the signature stripped', async () => {
    const token = await signRaw(claims(), { header: { alg: 'none' } });
    const [h, p] = token.split('.');
    expect(rejected(await check(`${h}.${p}.`))).toBe(true);
  });

  it('rejects a request without token', async () => {
    expect(rejected(await run(guard, { headers: {} }))).toBe(true);
    expect(rejected(await run(guard, {}))).toBe(true);
  });

  it('bearer extractor rejects "Bearer" with no token, "Basic x", two tokens, and a header array', async () => {
    const token = await signRaw(claims());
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
    const token = await signRaw(claims());
    const outcome = await run(guard, { headers: { authorization: `bEaReR ${token}` } });
    expect(outcome).not.toBeInstanceOf(Error);
  });

  it('failure is UnauthorizedException with message "Unauthorized" and no jose details', async () => {
    for (const token of [
      await signRaw(claims({ iss: 'evil' })),
      await signRaw(claims({ exp: nowSec() - 60 })),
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

describe('typ and claim rules', () => {
  const issuerGuard = () => guardFrom(AuthenticationModule.register(serverOptions), JwtAuthGuard);
  const typed = (typ: string | undefined, extra: Record<string, unknown> = {}) =>
    signRaw(claims(extra), { header: { typ } });

  it('JwtAuthGuard rejects a token with typ JWT', async () => {
    const guard = await issuerGuard();
    expect(rejected(await run(guard, bearer(await typed('JWT'))))).toBe(true);
  });

  it('JwtAuthGuard accepts typ application/at+jwt (media-type form)', async () => {
    const guard = await issuerGuard();
    const outcome = await run(guard, bearer(await typed('application/at+jwt')));
    expect(outcome).not.toBeInstanceOf(Error);
  });

  it.each([
    ['without jti', { jti: undefined }],
    ['with an empty jti', { jti: '' }],
    ['with non-string jti', { jti: 42 }],
    ['without iat', { iat: undefined }],
    ['with a non-numeric iat', { iat: 'now' }],
  ])('JwtAuthGuard rejects a token %s', async (_, override) => {
    const guard = await issuerGuard();
    expect(rejected(await run(guard, bearer(await typed('at+jwt', override))))).toBe(true);
  });

  it('JwtClientAuthGuard default rejects typ JWT and a missing typ', async () => {
    const guard = await clientGuard();
    expect(rejected(await run(guard, bearer(await typed('JWT'))))).toBe(true);
    expect(rejected(await run(guard, bearer(await typed(undefined))))).toBe(true);
  });

  it('JwtClientAuthGuard default rejects a token without jti or iat', async () => {
    const guard = await clientGuard();
    for (const override of [{ jti: undefined }, { iat: undefined }]) {
      expect(rejected(await run(guard, bearer(await typed('at+jwt', override))))).toBe(true);
    }
  });

  it('JwtClientAuthGuard with allowGenericTyp accepts typ JWT, a missing typ and at+jwt, without jti or iat', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    for (const typ of ['JWT', undefined, 'at+jwt']) {
      for (const override of [{}, { jti: undefined, iat: undefined }]) {
        const outcome = await run(guard, bearer(await typed(typ, override)));
        expect(outcome).not.toBeInstanceOf(Error);
      }
    }
  });

  it('JwtClientAuthGuard with allowGenericTyp still rejects a present non-string jti', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    for (const override of [{ jti: 42 }, { jti: '' }, { iat: 'now' }]) {
      expect(rejected(await run(guard, bearer(await typed('JWT', override))))).toBe(true);
    }
  });

  it('JwtClientAuthGuard with allowGenericTyp still rejects refresh+jwt and other typs', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    for (const typ of ['refresh+jwt', 'dpop+jwt']) {
      expect(rejected(await run(guard, bearer(await typed(typ))))).toBe(true);
    }
  });

  it('JwtClientAuthGuard with allowGenericTyp rejects token_use refresh', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    for (const typ of ['JWT', undefined]) {
      const token = await typed(typ, { token_use: 'refresh' });
      expect(rejected(await run(guard, bearer(token)))).toBe(true);
    }
    const access = await typed('JWT', { token_use: 'access' });
    expect(await run(guard, bearer(access))).not.toBeInstanceOf(Error);
  });

  it('generic mode rejects token_use id', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    const token = await typed('JWT', { token_use: 'id' });
    expect(rejected(await run(guard, bearer(token)))).toBe(true);
  });

  it('generic mode rejects token_use 123', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    const token = await typed('JWT', { token_use: 123 });
    expect(rejected(await run(guard, bearer(token)))).toBe(true);
  });

  it('generic mode accepts absent token_use and token_use access', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    for (const extra of [{}, { token_use: 'access' }]) {
      for (const typ of ['JWT', undefined, 'at+jwt']) {
        const outcome = await run(guard, bearer(await typed(typ, extra)));
        expect(outcome).not.toBeInstanceOf(Error);
      }
    }
  });

  it('JwtClientAuthGuard with allowGenericTyp still requires sub and exp', async () => {
    const guard = await clientGuard({ ...clientOptions, allowGenericTyp: true });
    for (const override of [{ sub: undefined }, { exp: undefined }]) {
      expect(rejected(await run(guard, bearer(await typed('JWT', override))))).toBe(true);
    }
  });

  it('client with local keys { publicKey, kid: "provider-kid-1" } accepts a token whose header kid is provider-kid-1, and rejects kid "other"', async () => {
    const guard = await clientGuard({
      ...clientOptions,
      keys: [{ publicKey: clientOptions.keys?.[0]?.publicKey as string, kid: 'provider-kid-1' }],
    });
    const token = (kid: string) => signRaw(claims(), { header: { kid } });
    expect(await run(guard, bearer(await token('provider-kid-1')))).not.toBeInstanceOf(Error);
    expect(rejected(await run(guard, bearer(await token('other'))))).toBe(true);
  });

  it('JwtClientAuthGuard honours algorithms', async () => {
    const guard = await clientGuard({ ...clientOptions, algorithms: ['ES256'] });
    expect(rejected(await run(guard, bearer(await signRaw(claims()))))).toBe(true);
  });
});

describe('claims a verified token must really carry', () => {
  it('exp or iat too large for a number is refused: the token would never expire', async () => {
    // JSON has no Infinity, but `1e999` parses to it.
    const raw = (JSON as unknown as { rawJSON(text: string): number }).rawJSON('1e999');
    for (const guard of [await clientGuard(), await clientGuard({ ...clientOptions, allowGenericTyp: true })]) {
      expect(rejected(await run(guard, bearer(await signRaw(claims({ exp: raw })))))).toBe(true);
      expect(rejected(await run(guard, bearer(await signRaw(claims({ iat: raw })))))).toBe(true);
    }
  });

  it('a polluted prototype does not supply a missing jti or iat', async () => {
    const guard = await clientGuard();
    const proto = Object.prototype as Record<string, unknown>;
    for (const [claim, value] of [['jti', 'x'], ['iat', nowSec()]] as const) {
      const token = await signRaw(claims({ [claim]: undefined }));
      proto[claim] = value;
      try {
        expect(rejected(await run(guard, bearer(token)))).toBe(true);
      } finally {
        delete proto[claim];
      }
    }
  });
});

describe('issuer and client modules in one app', () => {
  // Same iss/aud on both sides: only the keys tell the two token sources apart.
  const clientPair = ed25519Pair();

  @Public()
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
        globalGuard: false,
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
    const { accessToken: issued } = await app
      .get(AuthenticationService)
      .issueSession('u1', { amr: ['pwd'] });
    const foreign = await signRaw(claims(), { privateKey: clientPair.privateKey });

    await call('/issuer', issued).expect(200);
    await call('/client', foreign).expect(200);
    await call('/client', issued).expect(401);
    await call('/issuer', foreign).expect(401);
  });
});

describe('@UseClientAuth() in a two-module app (issuer global guard on)', () => {
  const clientPair = ed25519Pair();

  @Controller()
  class MarkedController {
    @Get('orders')
    @UseClientAuth()
    @Roles('admin')
    orders() {
      return { ok: true };
    }

    @Get('mine')
    @UseIssuerAuth()
    mine() {
      return { ok: true };
    }
  }

  @Module({
    imports: [
      AuthenticationModule.register(serverOptions),
      AuthenticationClientModule.register({
        ...clientOptions,
        keys: [{ publicKey: clientPair.publicKey }],
        globalGuard: false,
      }),
    ],
    controllers: [MarkedController],
  })
  class MarkedApp {}

  let app: INestApplication;
  beforeAll(async () => {
    const ref = await Test.createTestingModule({ imports: [MarkedApp] }).compile();
    app = ref.createNestApplication({ logger: false });
    await app.init();
  });
  afterAll(() => app.close());

  const call = (path: string, token?: string) => {
    const req = request(app.getHttpServer()).get(path);
    return token === undefined ? req : req.auth(token, { type: 'bearer' });
  };

  it('client token without admin 403, with admin 200, issuer token 401, no token 401', async () => {
    const sign = (roles: string[]) =>
      signRaw(claims({ roles }), { privateKey: clientPair.privateKey });
    const { accessToken: issued } = await app
      .get(AuthenticationService)
      .issueSession('u1', { amr: ['pwd'], roles: ['admin'] });
    await call('/orders', await sign(['user'])).expect(403);
    await call('/orders', await sign(['admin'])).expect(200);
    await call('/orders', issued).expect(401);
    await call('/orders').expect(401);
  });

  it('@UseIssuerAuth() under the issuer global guard still authenticates with issuer keys', async () => {
    const { accessToken: issued } = await app
      .get(AuthenticationService)
      .issueSession('u1', { amr: ['pwd'] });
    await call('/mine', issued).expect(200);
    await call('/mine', await signRaw(claims(), { privateKey: clientPair.privateKey })).expect(401);
    await call('/mine').expect(401);
  });
});

describe('access-token revocation', () => {
  const revokedOnly = (jtis: string[]): TokenRevocationStore => ({
    revoke: () => Promise.resolve(),
    isRevoked: jti => Promise.resolve(jtis.includes(jti)),
  });

  it('a revoked jti is 401 on issuer and client guards', async () => {
    const revoked = claims({ jti: 'revoked-1' });
    const fine = claims({ jti: 'fine-1' });
    const store = revokedOnly(['revoked-1']);
    const guards = [
      await guardFrom(
        AuthenticationModule.register({ ...serverOptions, revocationStore: store }),
        JwtAuthGuard,
      ),
      await clientGuard({ ...clientOptions, revocationStore: store }),
    ];
    for (const guard of guards) {
      expect(rejected(await run(guard, bearer(await signRaw(revoked))))).toBe(true);
      expect(await run(guard, bearer(await signRaw(fine)))).not.toBeInstanceOf(Error);
    }
  });

  it("revocation store error is 503 and warns 'Revocation check failed' at most once per 30 s", async () => {
    const store: TokenRevocationStore = {
      revoke: () => Promise.resolve(),
      isRevoked: () => Promise.reject(new Error('redis down: secret-detail')),
    };
    const guard = await clientGuard({ ...clientOptions, revocationStore: store });
    const token = await signRaw(claims());
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const logs = () => warn.mock.calls.filter(a => a[0] === 'Revocation check failed');
    let clock = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => clock);
    try {
      expect(await run(guard, bearer(token))).toBeInstanceOf(ServiceUnavailableException);
      expect(logs()).toHaveLength(1);
      clock += 29_000;
      expect(await run(guard, bearer(token))).toBeInstanceOf(ServiceUnavailableException);
      expect(logs()).toHaveLength(1);
      clock += 2_000;
      expect(await run(guard, bearer(token))).toBeInstanceOf(ServiceUnavailableException);
      expect(logs()).toHaveLength(2);
      expect(JSON.stringify(warn.mock.calls)).not.toContain('secret-detail');
    } finally {
      vi.restoreAllMocks();
    }
  });

  it.each([undefined, null, 0, 1, '', 'false', {}])(
    'an answer that is not a boolean (%j) is a store failure: 503 and the warning',
    async answer => {
      const guard = await clientGuard({
        ...clientOptions,
        revocationStore: {
          revoke: () => Promise.resolve(),
          isRevoked: () => Promise.resolve(answer as never),
        },
      });
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      try {
        const outcome = await run(guard, bearer(await signRaw(claims())));
        expect(outcome).toBeInstanceOf(ServiceUnavailableException);
        expect(warn.mock.calls.filter(a => a[0] === 'Revocation check failed')).toHaveLength(1);
      } finally {
        vi.restoreAllMocks();
      }
    },
  );

  it('a clock that steps back does not silence the outage warnings', async () => {
    const revocationStore: TokenRevocationStore = {
      revoke: () => Promise.resolve(),
      isRevoked: () => Promise.reject(new Error('down')),
    };
    const keyStore: KeyStore = {
      getActiveSigningKey: () => Promise.reject(new Error('down')),
      getVerificationKeys: () => Promise.reject(new Error('down')),
    };
    const logger = new Logger('test');
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    let clock = Date.now();
    const verifier = (resolver: KeyResolver) =>
      new TokenVerifier(
        resolver,
        { issuer: 'test-issuer', audience: 'test-audience', algorithms: ['Ed25519'], typ: { values: ['at+jwt'] } },
        'strict',
        logger,
        revocationStore,
        () => clock,
      );
    const token = await signRaw(claims());
    const keys = await StaticKeyStore.create([{ privateKey: testPair.privateKey }]);
    for (const [v, message] of [
      [verifier(keyStoreResolver(keys)), 'Revocation check failed'],
      [verifier(keyStoreResolver(keyStore)), 'Key resolution failed'],
    ] as const) {
      const logs = () => warn.mock.calls.filter(a => a[0] === message);
      await expect(v.verify(token)).rejects.toBeInstanceOf(ServiceUnavailableException);
      clock -= 3_600_000;
      await expect(v.verify(token)).rejects.toBeInstanceOf(ServiceUnavailableException);
      expect(logs()).toHaveLength(2);
      clock += 1_000;
      await expect(v.verify(token)).rejects.toBeInstanceOf(ServiceUnavailableException);
      expect(logs()).toHaveLength(2);
    }
  });

  it('a revoked token stays rejected through the clock-tolerance window', async () => {
    const store = new MemoryTokenRevocationStore();
    const guard = await clientGuard({
      ...clientOptions,
      clockToleranceSec: 60,
      revocationStore: store,
    });
    const exp = nowSec() + 300;
    const token = await signRaw(claims({ jti: 'tol-1', exp }));
    await store.revoke('tol-1', (exp + 300) * 1000);
    vi.spyOn(Date, 'now').mockReturnValue((exp + 30) * 1000); // expired 30 s ago, within tolerance
    try {
      expect(rejected(await run(guard, bearer(token)))).toBe(true);
      // Control: unrevoked, the same token is still accepted inside the window.
      const fresh = await signRaw(claims({ jti: 'tol-2', exp }));
      expect(await run(guard, bearer(fresh))).not.toBeInstanceOf(Error);
    } finally {
      vi.restoreAllMocks();
    }
  });

  it('generic-mode token without jti skips the revocation check', async () => {
    const isRevoked = vi.fn(() => Promise.resolve(true));
    const guard = await clientGuard({
      ...clientOptions,
      allowGenericTyp: true,
      revocationStore: { revoke: () => Promise.resolve(), isRevoked },
    });
    const token = await signRaw(claims({ jti: undefined }), { header: { typ: 'JWT' } });
    expect(await run(guard, bearer(token))).not.toBeInstanceOf(Error);
    expect(isRevoked).not.toHaveBeenCalled();
  });
});

describe('guard pipeline', () => {
  class Routes {
    @Roles('admin')
    admin(): void {}
    open(): void {}
  }
  const adminRoute = { handler: Routes.prototype.admin, cls: Routes };

  @Public()
  class PublicRoutes {
    open(): void {}
  }
  const publicRoute = { handler: PublicRoutes.prototype.open, cls: PublicRoutes };

  const issuerGuard = (extra: Partial<typeof serverOptions> & Record<string, unknown> = {}) =>
    guardFrom(AuthenticationModule.register({ ...serverOptions, ...extra }), JwtAuthGuard);
  const tokenFor = (extra: Record<string, unknown> = {}) => signRaw(claims(extra));

  it('per-route guard enforces @Roles: admin allowed, user 403, no token 401', async () => {
    const guard = await issuerGuard();
    const ok = await run(guard, bearer(await tokenFor({ roles: ['admin'] })), adminRoute);
    expect(ok).not.toBeInstanceOf(Error);
    const denied = await run(guard, bearer(await tokenFor({ roles: ['user'] })), adminRoute);
    expect(denied).toBeInstanceOf(ForbiddenException);
    expect((denied as Error).message).toBe('Forbidden');
    expect(rejected(await run(guard, { headers: {} }, adminRoute))).toBe(true);
  });

  it('@Public class: public under the global guard, 401 under the per-route guard', async () => {
    const global = await globalGuard();
    const req: Request = { headers: {} };
    expect(await global.canActivate(context(req, publicRoute))).toBe(true);
    expect(req.user).toBeUndefined();
    const perRoute = await issuerGuard();
    expect(rejected(await run(perRoute, { headers: {} }, publicRoute))).toBe(true);
  });

  it('an inherited class @Public is ignored where @Roles applies (fail closed)', async () => {
    class Base {}
    class Sub extends Base {
      @Roles('admin')
      m(): void {}
    }
    // Applied after Sub exists, so the decoration-time check cannot see the subclass.
    Public()(Base);
    const route = { handler: Sub.prototype.m, cls: Sub };
    const global = await globalGuard();
    expect(rejected(await run(global, { headers: {} }, route))).toBe(true);
    const user = await run(global, bearer(await tokenFor({ roles: ['user'] })), route);
    expect(user).toBeInstanceOf(ForbiddenException);
    const admin = await run(global, bearer(await tokenFor({ roles: ['admin'] })), route);
    expect(admin).not.toBeInstanceOf(Error);
  });

  it("a global guard skips only the other module's marker; its own marker runs the pipeline", async () => {
    class Marked {
      @UseClientAuth()
      client(): void {}
      @UseIssuerAuth()
      issuer(): void {}
    }
    const clientRoute = { handler: Marked.prototype.client, cls: Marked };
    const issuerRoute = { handler: Marked.prototype.issuer, cls: Marked };
    const issuerGlobal = await globalGuard();
    expect(await issuerGlobal.canActivate(context({ headers: {} }, clientRoute))).toBe(true);
    expect(rejected(await run(issuerGlobal, { headers: {} }, issuerRoute))).toBe(true);
    const clientGlobal = await globalGuard({ module: 'client' });
    expect(await clientGlobal.canActivate(context({ headers: {} }, issuerRoute))).toBe(true);
    expect(rejected(await run(clientGlobal, { headers: {} }, clientRoute))).toBe(true);
  });

  it('global guard without @Public still requires a token', async () => {
    const global = await globalGuard();
    await expect(global.canActivate(context({ headers: {} }, adminRoute))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('enabled: false lets requests through without a token and leaves request.user unset', async () => {
    const global = await globalGuard({ enabled: false });
    const req: Request = { headers: {} };
    expect(await global.canActivate(context(req, adminRoute))).toBe(true);
    expect(req.user).toBeUndefined();
  });

  describe('cookie tokens and CSRF', () => {
    const cookieOnly = [fromCookie('at', { allowedOrigins: ['https://app.test'] })];
    const cookieReq = (token: string, method: string, headers: Record<string, string> = {}) => ({
      method,
      headers: { cookie: `at=${token}`, ...headers },
    });

    it('POST without Origin is 403; with an allowed Origin allowed; GET without Origin allowed', async () => {
      const guard = await issuerGuard({ extractors: cookieOnly });
      const token = await tokenFor();
      expect(await run(guard, cookieReq(token, 'POST'))).toBeInstanceOf(ForbiddenException);
      expect(
        await run(guard, cookieReq(token, 'POST', { origin: 'https://app.test' })),
      ).not.toBeInstanceOf(Error);
      expect(await run(guard, cookieReq(token, 'GET'))).not.toBeInstanceOf(Error);
    });

    it('a Bearer token on POST without Origin is not subject to CSRF', async () => {
      const guard = await issuerGuard({ extractors: [fromBearerHeader, ...cookieOnly] });
      const token = await tokenFor();
      const req = { method: 'POST', headers: { authorization: `Bearer ${token}` } };
      expect(await run(guard, req)).not.toBeInstanceOf(Error);
    });

    it('a malformed custom extractor with cookie: null does not throw a TypeError', async () => {
      const token = await tokenFor();
      const custom = Object.assign(() => token, { cookie: null });
      const guard = await issuerGuard({ extractors: [custom] });
      expect(await run(guard, { method: 'POST', headers: {} })).not.toBeInstanceOf(TypeError);
    });
  });

  describe('validateUser', () => {
    const withValidate = (validateUser: () => unknown) =>
      issuerGuard({ validateUser: validateUser as never });

    it('an object becomes request.user, and @Roles is still evaluated on the verified payload', async () => {
      const guard = await withValidate(() => ({ id: 1 }));
      const outcome = await run(guard, bearer(await tokenFor({ roles: ['admin'] })), adminRoute);
      expect((outcome as Request).user).toEqual({ id: 1 });
      const mapped = await withValidate(() => ({ roles: ['admin'] }));
      const denied = await run(mapped, bearer(await tokenFor()), adminRoute);
      expect(denied).toBeInstanceOf(ForbiddenException);
    });

    it('receives a frozen deep copy: mutating roles or amr does not grant access', async () => {
      let seen: unknown;
      const guard = await withValidate(((payload: Record<string, unknown>) => {
        seen = payload;
        Reflect.set(payload, 'roles', ['admin']);
        Reflect.set(payload.amr as object, '0', 'mfa');
        return true;
      }) as never);
      const token = await tokenFor({ roles: ['user'], amr: ['pwd'] });
      const outcome = await run(guard, bearer(token), adminRoute);
      expect(outcome).toBeInstanceOf(ForbiddenException);
      expect(Object.isFrozen(seen)).toBe(true);
      expect(Object.isFrozen((seen as { amr: unknown }).amr)).toBe(true);
    });

    it('a mutation that would throw in strict mode surfaces as the TypeError, never access', async () => {
      const guard = await withValidate(((payload: Record<string, unknown>) => {
        payload.roles = ['admin'];
        return true;
      }) as never);
      const outcome = await run(guard, bearer(await tokenFor({ roles: ['user'] })), adminRoute);
      expect(outcome).toBeInstanceOf(TypeError);
    });

    it('true keeps the payload as user', async () => {
      const guard = await withValidate(() => true);
      const outcome = await run(guard, bearer(await tokenFor()));
      expect((outcome as Request).user).toMatchObject({ sub: 'u1' });
    });

    it.each([[null], [undefined], [false]])('%s is 401', async falsy => {
      const guard = await withValidate(() => falsy);
      expect(rejected(await run(guard, bearer(await tokenFor())))).toBe(true);
    });

    it('async results are awaited', async () => {
      const guard = await withValidate(() => Promise.resolve({ id: 2 }));
      expect(((await run(guard, bearer(await tokenFor()))) as Request).user).toEqual({ id: 2 });
    });

    it('an array result rejects with the exact error', async () => {
      const guard = await withValidate(() => []);
      const outcome = await run(guard, bearer(await tokenFor()));
      expect((outcome as Error).message).toBe(
        'validateUser must return an object, true, or a falsy value',
      );
    });

    it('receives (payload, context)', async () => {
      const spy = vi.fn(() => true);
      const guard = await withValidate(spy);
      const ctx = context(bearer(await tokenFor()));
      await guard.canActivate(ctx);
      expect(spy).toHaveBeenCalledWith(expect.objectContaining({ sub: 'u1' }), ctx);
    });

    it('any other value rejects with the exact error', async () => {
      const guard = await withValidate(() => 42);
      const outcome = await run(guard, bearer(await tokenFor()));
      expect((outcome as Error).message).toBe(
        'validateUser must return an object, true, or a falsy value',
      );
      expect(outcome).not.toBeInstanceOf(UnauthorizedException);
    });

    it('a throw propagates unchanged', async () => {
      const guard = await withValidate(() => {
        throw new ImATeapotException();
      });
      expect(await run(guard, bearer(await tokenFor()))).toBeInstanceOf(ImATeapotException);
    });
  });

  describe('websocket context', () => {
    it('a handshake auth.token is verified and client.data.user is set', async () => {
      const guard = await issuerGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      expect(await guard.canActivate(wsContext(client))).toBe(true);
      expect((client.data as { user: unknown }).user).toMatchObject({ sub: 'u1' });
    });

    it('without a token the guard throws WsException and client.data.user stays unset', async () => {
      const guard = await issuerGuard();
      const client: Record<string, unknown> = { handshake: { auth: {}, headers: {} } };
      await expect(guard.canActivate(wsContext(client))).rejects.toBeInstanceOf(WsException);
      expect(client.data).toBeUndefined();
    });

    it('a stale client.data.user from a previous message is cleared when the next one fails', async () => {
      const guard = await issuerGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      await guard.canActivate(wsContext(client));
      expect((client.data as { user?: unknown }).user).toBeDefined();
      client.handshake = { auth: {}, headers: {} };
      await expect(guard.canActivate(wsContext(client))).rejects.toBeInstanceOf(WsException);
      expect((client.data as { user?: unknown }).user).toBeUndefined();
    });

    it('a @Public message leaves the last verified user in place (not proof of a valid token)', async () => {
      const global = await globalGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      await global.canActivate(wsContext(client));
      const user = (client.data as { user?: unknown }).user;
      expect(user).toBeDefined();
      expect(await global.canActivate(wsContext(client, publicRoute))).toBe(true);
      expect((client.data as { user?: unknown }).user).toBe(user);
    });

    it('the user is never cleared before verification, so a concurrent message keeps it', async () => {
      const guard = await issuerGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      await guard.canActivate(wsContext(client));
      const pending = guard.canActivate(wsContext(client));
      expect((client.data as { user?: unknown }).user).toBeDefined();
      expect(await pending).toBe(true);
      expect((client.data as { user?: unknown }).user).toBeDefined();
    });

    it('concurrent A valid + B failing on one socket: A still reads its own user', async () => {
      const guard = await issuerGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      const a = wsContext(client, {}, { msg: 'a' });
      const b = wsContext(client, {}, { msg: 'b' });
      const pendingA = guard.canActivate(a);
      client.handshake = { auth: {}, headers: {} };
      const pendingB = guard.canActivate(b);
      const [resultA, resultB] = await Promise.allSettled([pendingA, pendingB]);
      expect(resultA).toEqual({ status: 'fulfilled', value: true });
      expect(resultB.status === 'rejected' && resultB.reason).toBeInstanceOf(WsException);
      expect(readUser(a)).toMatchObject({ sub: 'u1' });
      expect(readUser(b)).toBeUndefined();
    });

    it('@CurrentUser on a @Public message after a verified one is undefined', async () => {
      const global = await globalGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      await global.canActivate(wsContext(client, {}, { msg: 1 }));
      const open = wsContext(client, publicRoute, { msg: 2 });
      expect(await global.canActivate(open)).toBe(true);
      expect(readUser(open)).toBeUndefined();
    });

    it('a primitive payload never carries a user', async () => {
      const guard = await issuerGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      const text = wsContext(client, {}, 'hello');
      expect(await guard.canActivate(text)).toBe(true);
      expect(readUser(text)).toBeUndefined();
      expect((client.data as { user?: unknown }).user).toMatchObject({ sub: 'u1' });
    });

    it('a user the app set survives a failed message', async () => {
      const guard = await issuerGuard();
      const appUser = { sub: 'app' };
      const client: Record<string, unknown> = {
        handshake: { auth: {}, headers: {} },
        data: { user: appUser },
      };
      await expect(guard.canActivate(wsContext(client))).rejects.toBeInstanceOf(WsException);
      expect((client.data as { user?: unknown }).user).toBe(appUser);
    });

    it('a user the app set survives a @Public message', async () => {
      const global = await globalGuard();
      const appUser = { sub: 'app' };
      const client: Record<string, unknown> = { handshake: {}, data: { user: appUser } };
      expect(await global.canActivate(wsContext(client, publicRoute))).toBe(true);
      expect((client.data as { user?: unknown }).user).toBe(appUser);
    });

    it('a disabled guard leaves client.data.user untouched', async () => {
      const global = await globalGuard({ enabled: false });
      const guardSet = await issuerGuard();
      const client: Record<string, unknown> = {
        handshake: { auth: { token: await tokenFor() }, headers: {} },
      };
      await guardSet.canActivate(wsContext(client));
      const user = (client.data as { user?: unknown }).user;
      expect(user).toBeDefined();
      expect(await global.canActivate(wsContext(client))).toBe(true);
      expect((client.data as { user?: unknown }).user).toBe(user);
    });

    it('a cookie-borne handshake token without an allowed Origin is 403', async () => {
      const guard = await issuerGuard({
        extractors: [fromCookie('at', { allowedOrigins: ['https://app.test'] })],
      });
      const token = await tokenFor();
      const client: Record<string, unknown> = { handshake: { headers: { cookie: `at=${token}` } } };
      await expect(guard.canActivate(wsContext(client))).rejects.toBeInstanceOf(WsException);
      expect(client.data).toBeUndefined();
    });
  });

  it('an unsupported (rpc) context is 401, or allowed under @Public with the global guard', async () => {
    const guard = await issuerGuard();
    await expect(guard.canActivate(rpcContext())).rejects.toBeInstanceOf(UnauthorizedException);
    const global = await globalGuard();
    expect(await global.canActivate(rpcContext(publicRoute))).toBe(true);
  });

  it('an http request with an own auth.token and no Authorization header is 401 (handshake extractor is ws-only)', async () => {
    const guard = await issuerGuard();
    const req = { headers: {}, auth: { token: await tokenFor() } };
    expect(rejected(await run(guard, req))).toBe(true);
  });
});

describe('options stay private to the modules', () => {
  @Module({})
  class FeatureModule {}

  const leaking = (token: symbol): Promise<unknown> => {
    @Module({
      providers: [{ provide: 'LEAK', useFactory: (o: unknown) => o, inject: [token] }],
    })
    class LeakModule {}
    return Test.createTestingModule({
      imports: [
        AuthenticationModule.register(serverOptions),
        AuthenticationClientModule.register({
          ...clientOptions,
          keys: [{ publicKey: ed25519Pair().publicKey }],
        }),
        LeakModule,
      ],
    }).compile();
  };

  it('a feature module cannot inject the options tokens', async () => {
    await expect(leaking(AUTH_MODULE_OPTIONS)).rejects.toThrow();
    await expect(leaking(AUTH_CLIENT_OPTIONS)).rejects.toThrow();
  });

  it('the per-route guards still resolve in a feature module', async () => {
    const ref = await Test.createTestingModule({
      imports: [
        AuthenticationModule.register(serverOptions),
        AuthenticationClientModule.register({
          ...clientOptions,
          keys: [{ publicKey: ed25519Pair().publicKey }],
        }),
        FeatureModule,
      ],
    }).compile();
    expect(ref.get(JwtAuthGuard)).toBeInstanceOf(JwtAuthGuard);
    expect(ref.get(JwtClientAuthGuard)).toBeInstanceOf(JwtClientAuthGuard);
  });
});
