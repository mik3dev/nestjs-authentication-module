import { afterAll, beforeAll, describe, it, expect, vi } from 'vitest';
import {
  Controller,
  Get,
  Logger,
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
import {
  MemoryTokenRevocationStore,
  type TokenRevocationStore,
} from '../sessions/token-revocation-store';
import { JwtAuthGuard, JwtClientAuthGuard } from '.';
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
/** A JWT typed as a refresh token, as some issuers sign them: never an access token. */
const asRefresh = { header: { typ: 'refresh+jwt' } };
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

  it("revocation store error is 401 and warns 'Revocation check failed' at most once per 30 s", async () => {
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
      expect(rejected(await run(guard, bearer(token)))).toBe(true);
      expect(logs()).toHaveLength(1);
      clock += 29_000;
      expect(rejected(await run(guard, bearer(token)))).toBe(true);
      expect(logs()).toHaveLength(1);
      clock += 2_000;
      expect(rejected(await run(guard, bearer(token)))).toBe(true);
      expect(logs()).toHaveLength(2);
      expect(JSON.stringify(warn.mock.calls)).not.toContain('secret-detail');
    } finally {
      vi.restoreAllMocks();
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
