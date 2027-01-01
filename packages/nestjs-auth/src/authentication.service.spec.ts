import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { Logger, UnauthorizedException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  keyStoreResolver,
  MemoryKeyStore,
  SIGNING_ALGORITHMS,
  verifyJwt,
  type KeyStore,
} from '@mik3dev/auth-crypto';
import { AuthenticationModule } from './authentication.module';
import { AuthenticationService } from './authentication.service';
import type { AuthModuleOptions } from './interfaces';
import {
  MemoryRefreshTokenStore,
  type RefreshTokenRecord,
  type RefreshTokenStore,
} from './sessions/refresh-token-store';
import { MemoryTokenRevocationStore } from './sessions/token-revocation-store';
import { REFRESH_TOKEN_PATTERN } from './sessions/session';
import { AUTH_CLOCK } from './tokens';

const SEC = 1000;
const DAY = 86_400 * SEC;
// Access iat/exp follow AUTH_CLOCK and `verify` checks exp against the real clock, so the fake
// clock starts at the current whole second.
const T0 = Math.floor(Date.now() / SEC) * SEC;

const header = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()) as Record<string, unknown>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const NOT_GIVEN = { clientId: undefined, audience: undefined, loginId: undefined };

/** Delegates to a real MemoryRefreshTokenStore and records every call. */
function spyStore(inner: RefreshTokenStore = new MemoryRefreshTokenStore()) {
  return {
    save: vi.fn((record: RefreshTokenRecord) => inner.save(record)),
    find: vi.fn((hash: string, now: number) => inner.find(hash, now)),
    consume: vi.fn((hash: string, now: number) => inner.consume(hash, now)),
    revokeFamily: vi.fn((familyId: string) => inner.revokeFamily(familyId)),
    revokeSubject: vi.fn((subject: string) => inner.revokeSubject(subject)),
  };
}
type SpyStore = ReturnType<typeof spyStore>;
const storeCalls = (s: SpyStore) =>
  s.save.mock.calls.length +
  s.find.mock.calls.length +
  s.consume.mock.calls.length +
  s.revokeFamily.mock.calls.length +
  s.revokeSubject.mock.calls.length;

let clock: number;
let keyStore: MemoryKeyStore;

async function setup(
  overrides: Partial<AuthModuleOptions> = {},
  ks: KeyStore = keyStore,
): Promise<AuthenticationService> {
  const options: AuthModuleOptions = {
    keyStore: ks,
    issuer: 'test-issuer',
    audience: 'test-audience',
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
    refreshTokenStore: new MemoryRefreshTokenStore(),
    ...overrides,
  };
  const ref = await Test.createTestingModule({
    imports: [AuthenticationModule.register(options)],
  })
    .overrideProvider(AUTH_CLOCK)
    .useValue(() => clock)
    .compile();
  return ref.get(AuthenticationService);
}

const verify = (token: string) =>
  verifyJwt(token, keyStoreResolver(keyStore), {
    issuer: 'test-issuer',
    audience: 'test-audience',
    algorithms: SIGNING_ALGORITHMS,
    typ: { values: ['at+jwt'] },
  });

beforeEach(async () => {
  clock = T0;
  keyStore = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('AuthenticationService.issueSession', () => {
  it('issueSession returns Bearer session; access token has typ at+jwt, sub, amr, auth_time, jti; refresh token matches REFRESH_TOKEN_PATTERN', async () => {
    const service = await setup();
    const session = await service.issueSession('u1', { amr: ['pwd'] });

    expect(session).toMatchObject({
      tokenType: 'Bearer',
      expiresIn: 900,
      refreshExpiresIn: 7 * 86_400,
    });
    expect(session.refreshToken).toMatch(REFRESH_TOKEN_PATTERN);
    expect(header(session.accessToken)).toMatchObject({
      typ: 'at+jwt',
      alg: 'Ed25519',
      kid: (await keyStore.getActiveSigningKey()).kid,
    });
    const claims = await verify(session.accessToken);
    expect(claims).toMatchObject({
      sub: 'u1',
      amr: ['pwd'],
      auth_time: Math.floor(T0 / 1000),
      iss: 'test-issuer',
      aud: 'test-audience',
    });
    expect(claims.jti).toMatch(UUID);
    expect((claims.exp as number) - (claims.iat as number)).toBe(900);
    expect(claims).not.toHaveProperty('scope');
    expect(claims).not.toHaveProperty('roles');
    expect(claims).not.toHaveProperty('token_use');
  });

  it('puts scope, roles, auth_time and the caller claims in the access token', async () => {
    const service = await setup();
    const session = await service.issueSession('u1', {
      amr: ['pwd', 'otp'],
      authTimeSec: 1234,
      scope: ['read', 'write'],
      roles: ['admin'],
      claims: { tenant: 't1' },
    });
    expect(await verify(session.accessToken)).toMatchObject({
      sub: 'u1',
      amr: ['pwd', 'otp'],
      auth_time: 1234,
      scope: 'read write',
      roles: ['admin'],
      tenant: 't1',
    });
  });

  it('stores only the hash of the refresh token, never the token', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    const session = await service.issueSession('u1', { amr: ['pwd'] });
    expect(store.save).toHaveBeenCalledTimes(1);
    const [record] = store.save.mock.calls[0];
    expect(record.tokenHash).toMatch(/^[0-9a-f]{64}$/);
    expect(record.familyId).toMatch(UUID);
    expect(record.expiresAt).toBe(T0 + 7 * DAY);
    expect(record.familyExpiresAt).toBeUndefined();
    expect(JSON.stringify(record)).not.toContain(session.refreshToken);
  });

  it('gives every login its own family and jti', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    const a = await service.issueSession('u1', { amr: ['pwd'] });
    const b = await service.issueSession('u1', { amr: ['pwd'] });
    expect(store.save.mock.calls[0][0].familyId).not.toBe(store.save.mock.calls[1][0].familyId);
    expect((await verify(a.accessToken)).jti).not.toBe((await verify(b.accessToken)).jti);
  });

  it('rejects invalid input with a plain Error, before touching the store', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    await expect(service.issueSession('', { amr: ['pwd'] })).rejects.toThrow(
      new Error('invalid session subject'),
    );
    await expect(service.issueSession('u1', { amr: [] })).rejects.toThrow(new Error('invalid amr'));
    expect(storeCalls(store)).toBe(0);
  });

  it('after rotate(), new tokens carry the new kid', async () => {
    const service = await setup();
    const before = header((await service.issueSession('u1', { amr: ['pwd'] })).accessToken).kid;
    const promoted = await keyStore.rotate();
    const after = header((await service.issueSession('u1', { amr: ['pwd'] })).accessToken).kid;
    expect(after).toBe(promoted.kid);
    expect(after).not.toBe(before);
  });
});

describe('AuthenticationService.refreshSession', () => {
  it('refreshSession rotates: new tokens differ, old refresh token now fails', async () => {
    const service = await setup();
    const first = await service.issueSession('u1', {
      amr: ['pwd'],
      scope: 'read',
      roles: ['admin'],
      claims: { tenant: 't1' },
    });
    clock += 60 * SEC;
    const second = await service.refreshSession(first.refreshToken);

    expect(second.refreshToken).toMatch(REFRESH_TOKEN_PATTERN);
    expect(second.refreshToken).not.toBe(first.refreshToken);
    expect(second.accessToken).not.toBe(first.accessToken);
    expect(second).toMatchObject({
      tokenType: 'Bearer',
      expiresIn: 900,
      refreshExpiresIn: 7 * 86_400,
    });
    // Session data is frozen at login: auth_time stays the original login time.
    expect(await verify(second.accessToken)).toMatchObject({
      sub: 'u1',
      amr: ['pwd'],
      auth_time: Math.floor(T0 / 1000),
      scope: 'read',
      roles: ['admin'],
      tenant: 't1',
    });

    await expect(service.refreshSession(first.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('reusing a rotated refresh token revokes the family: the successor fails too, warn logged once with the fixed message', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    const second = await service.refreshSession(first.refreshToken);

    const error = await service.refreshSession(first.refreshToken).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(UnauthorizedException);
    expect((error as Error).message).toBe('Unauthorized');
    expect(store.revokeFamily).toHaveBeenCalledWith(store.save.mock.calls[0][0].familyId);

    await expect(service.refreshSession(second.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(warn.mock.calls).toEqual([['Refresh token reuse detected']]);
    expect(JSON.stringify(warn.mock.calls)).not.toContain(first.refreshToken);
  });

  it('a used token that comes back after its own expiry still revokes the family', async () => {
    const service = await setup({ refreshTokenExpiresIn: '60m' });
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const stolen = await service.issueSession('u1', { amr: ['pwd'] });
    clock = T0 + 30 * 60 * SEC;
    const thief = await service.refreshSession(stolen.refreshToken);

    clock = T0 + 61 * 60 * SEC; // the stolen token was good for 60 min; the thief's is alive
    await expect(service.refreshSession(stolen.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(warn.mock.calls).toEqual([['Refresh token reuse detected']]);
    await expect(service.refreshSession(thief.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('refresh token expires after refreshTokenExpiresIn (fake clock)', async () => {
    const service = await setup();
    const a = await service.issueSession('u1', { amr: ['pwd'] });
    const b = await service.issueSession('u1', { amr: ['pwd'] });

    clock = T0 + 7 * DAY - 1;
    await expect(service.refreshSession(a.refreshToken)).resolves.toBeDefined();
    clock = T0 + 7 * DAY;
    await expect(service.refreshSession(b.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('sessionMaxAge caps the family across rotations (fake clock)', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store, sessionMaxAge: '10d' });
    const s0 = await service.issueSession('u1', { amr: ['pwd'] });
    expect(s0.refreshExpiresIn).toBe(7 * 86_400);
    expect(store.save.mock.calls[0][0].familyExpiresAt).toBe(T0 + 10 * DAY);

    clock = T0 + 6 * DAY;
    const s1 = await service.refreshSession(s0.refreshToken);
    expect(s1.refreshExpiresIn).toBe(4 * 86_400); // capped by the family, not 7d
    expect(store.save.mock.calls[1][0]).toMatchObject({
      expiresAt: T0 + 10 * DAY,
      familyExpiresAt: T0 + 10 * DAY,
    });

    clock = T0 + 9 * DAY;
    const s2 = await service.refreshSession(s1.refreshToken);
    expect(s2.refreshExpiresIn).toBe(86_400);

    clock = T0 + 10 * DAY;
    await expect(service.refreshSession(s2.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('enforces the family deadline even when a store ignores expiresAt', async () => {
    const record: RefreshTokenRecord = {
      tokenHash: 'h',
      familyId: 'f',
      expiresAt: T0 + 7 * DAY,
      familyExpiresAt: T0 + 3600 * SEC,
      session: { ...NOT_GIVEN, subject: 'u1', amr: ['pwd'], authTimeSec: 0, claims: {} },
    };
    const lenient: RefreshTokenStore = {
      save: async () => undefined,
      find: async () => ({ status: 'ok', record }),
      consume: async () => ({ status: 'ok', record }),
      revokeFamily: async () => undefined,
      revokeSubject: async () => undefined,
    };
    const service = await setup({ sessionMaxAge: '1h', refreshTokenStore: lenient });
    const token = 'a'.repeat(43);
    clock = T0 + 3600 * SEC;
    await expect(service.refreshSession(token)).rejects.toBeInstanceOf(UnauthorizedException);
    clock = T0 + 3600 * SEC - SEC;
    await expect(service.refreshSession(token)).resolves.toMatchObject({
      expiresIn: 1,
      refreshExpiresIn: 1,
    });
  });

  it('a store returning a NaN familyExpiresAt fails closed (401)', async () => {
    const record: RefreshTokenRecord = {
      tokenHash: 'h',
      familyId: 'f',
      expiresAt: T0 + 7 * DAY,
      familyExpiresAt: Number.NaN,
      session: { ...NOT_GIVEN, subject: 'u1', amr: ['pwd'], authTimeSec: 0, claims: {} },
    };
    const lenient: RefreshTokenStore = {
      save: vi.fn(async () => undefined),
      find: async () => ({ status: 'ok', record }),
      consume: async () => ({ status: 'ok', record }),
      revokeFamily: async () => undefined,
      revokeSubject: async () => undefined,
    };
    const service = await setup({ refreshTokenStore: lenient });
    await expect(service.refreshSession('a'.repeat(43))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(lenient.save).not.toHaveBeenCalled();
  });

  it('access expiresIn and JWT exp are capped by sessionMaxAge', async () => {
    const service = await setup({ sessionMaxAge: '10m' });
    const s0 = await service.issueSession('u1', { amr: ['pwd'] });
    expect(s0.expiresIn).toBe(600);
    const c0 = await verify(s0.accessToken);
    expect((c0.exp as number) - (c0.iat as number)).toBe(600);

    clock = T0 + 9 * 60 * SEC;
    const s1 = await service.refreshSession(s0.refreshToken);
    expect(s1.expiresIn).toBe(60);
    expect(s1.refreshExpiresIn).toBe(60);
    const c1 = await verify(s1.accessToken);
    expect((c1.exp as number) - (c1.iat as number)).toBe(s1.expiresIn);
  });

  it('refresh with less than 1 s to the family deadline is 401', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store, sessionMaxAge: '10m' });
    const s0 = await service.issueSession('u1', { amr: ['pwd'] });
    clock = T0 + 10 * 60 * SEC - 999;
    await expect(service.refreshSession(s0.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    // Decided before the token is used up: no successor, and a retry is no replay.
    expect(store.consume).not.toHaveBeenCalled();
    expect(store.save).toHaveBeenCalledTimes(1);
  });

  it('the family deadline is checked again after consume, when find did not show it', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store, sessionMaxAge: '10m' });
    const s0 = await service.issueSession('u1', { amr: ['pwd'] });
    clock = T0 + 10 * 60 * SEC - 999;
    store.find.mockResolvedValueOnce({ status: 'invalid' });
    await expect(service.refreshSession(s0.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(store.consume).toHaveBeenCalledTimes(1);
    expect(store.save).toHaveBeenCalledTimes(1);
  });

  it('a store that gives null for no claims, scope and roles refreshes as without them', async () => {
    const inner = new MemoryRefreshTokenStore();
    const store = spyStore(inner);
    const service = await setup({ refreshTokenStore: store });
    const s0 = await service.issueSession('u1', { amr: ['pwd'] });
    for (const method of ['find', 'consume'] as const) {
      store[method].mockImplementationOnce(async (hash, now) => {
        const result = await inner[method](hash, now);
        if (result.status !== 'ok') return result;
        const session = { ...result.record.session, claims: null, scope: null, roles: null };
        return { ...result, record: { ...result.record, session: session as never } };
      });
    }
    const s1 = await service.refreshSession(s0.refreshToken);
    expect(s1).not.toHaveProperty('scope');
    const claims = await verify(s1.accessToken);
    expect(claims).not.toHaveProperty('scope');
    expect(claims).not.toHaveProperty('roles');
  });

  it('refreshSession works when a store returns session.claims as a class instance', async () => {
    class ClaimsRow {
      tenant = 't1';
      sub = 'evil';
      token_use = 'refresh';
    }
    const inner = new MemoryRefreshTokenStore();
    // An ORM-like store: it hydrates claims into a class instance on read.
    const hydrating: RefreshTokenStore = {
      save: record => inner.save(record),
      find: (hash, now) => inner.find(hash, now),
      consume: async (hash, now) => {
        const result = await inner.consume(hash, now);
        if (result.status !== 'ok') return result;
        const claims = Object.assign(new ClaimsRow(), result.record.session.claims);
        Object.defineProperty(claims, '__proto__', {
          value: { polluted: true },
          enumerable: true,
        });
        return {
          status: 'ok',
          record: { ...result.record, session: { ...result.record.session, claims } },
        };
      },
      revokeFamily: familyId => inner.revokeFamily(familyId),
      revokeSubject: subject => inner.revokeSubject(subject),
    };
    const service = await setup({ refreshTokenStore: hydrating });
    const first = await service.issueSession('u1', { amr: ['pwd'], claims: { tenant: 't1' } });

    const second = await service.refreshSession(first.refreshToken);
    const payload = await verify(second.accessToken);
    expect(payload.tenant).toBe('t1');
    expect(payload.sub).toBe('u1');
    expect(payload).not.toHaveProperty('token_use');
    expect(Object.hasOwn(payload, '__proto__')).toBe(false);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    await expect(service.refreshSession(second.refreshToken)).resolves.toBeDefined();
  });

  it('refreshSession rejects garbage without touching the store', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    const { accessToken } = await service.issueSession('u1', { amr: ['pwd'] });
    store.save.mockClear();

    for (const garbage of [
      123,
      undefined,
      'x'.repeat(10_000_000),
      accessToken,
      'a'.repeat(42) + '=',
      'a'.repeat(21) + '.' + 'a'.repeat(21), // 43 chars, but not base64url
      null,
      { token: 'x' },
    ]) {
      const error = await service.refreshSession(garbage).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(UnauthorizedException);
      expect((error as Error).message).toBe('Unauthorized');
    }
    expect(storeCalls(store)).toBe(0);
  });

  it('a well-formed unknown token is 401', async () => {
    const service = await setup();
    await expect(service.refreshSession('a'.repeat(43))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('store and key-store errors propagate unchanged from refreshSession', async () => {
    let keysDown = false;
    const keyFailure = new Error('kms down');
    const flaky: KeyStore = {
      getActiveSigningKey: () =>
        keysDown ? Promise.reject(keyFailure) : keyStore.getActiveSigningKey(),
      getVerificationKeys: () => keyStore.getVerificationKeys(),
    };
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store }, flaky);
    const { refreshToken, sessionId } = await service.issueSession('u1', { amr: ['pwd'] });

    keysDown = true;
    await expect(service.refreshSession(refreshToken)).rejects.toBe(keyFailure);
    expect(store.consume).not.toHaveBeenCalled();
    keysDown = false;

    const consumeFailure = new Error('db down');
    store.consume.mockRejectedValueOnce(consumeFailure);
    const consumeError = await service.refreshSession(refreshToken).catch((e: unknown) => e);
    expect(consumeError).toBe(consumeFailure);
    expect(consumeError).not.toBeInstanceOf(UnauthorizedException);

    const saveFailure = new Error('db write failed');
    store.save.mockRejectedValueOnce(saveFailure);
    const saveError = await service.refreshSession(refreshToken).catch((e: unknown) => e);
    expect(saveError).toBe(saveFailure);
    expect(saveError).not.toBeInstanceOf(UnauthorizedException);
    expect(store.consume).toHaveBeenCalledTimes(1); // only the one that failed
    // Neither failure used the token up: the client retries with it.
    expect((await service.refreshSession(refreshToken)).sessionId).toBe(sessionId);

    // A reuse whose revokeFamily fails surfaces the store error, not a 401.
    const fresh = await service.issueSession('u1', { amr: ['pwd'] });
    await service.refreshSession(fresh.refreshToken);
    const revokeFailure = new Error('revoke failed');
    store.revokeFamily.mockRejectedValueOnce(revokeFailure);
    await expect(service.refreshSession(fresh.refreshToken)).rejects.toBe(revokeFailure);
  });

  it.each(['before', 'after'] as const)(
    'logout racing refresh: revokeSession just %s the successor is saved refuses the refresh',
    async when => {
      const inner = new MemoryRefreshTokenStore();
      const store = spyStore(inner);
      const service = await setup({ refreshTokenStore: store });
      const first = await service.issueSession('u1', { amr: ['pwd'] });
      store.save.mockImplementationOnce(async record => {
        if (when === 'after') await inner.save(record);
        await service.revokeSession(first.refreshToken);
        if (when === 'before') await inner.save(record);
      });
      await expect(service.refreshSession(first.refreshToken)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
      const successor = store.save.mock.lastCall![0];
      expect(successor.familyId).toBe(first.sessionId);
      expect(await inner.consume(successor.tokenHash, clock)).toEqual({ status: 'invalid' });
    },
  );

  it('a token that find misses is used up first: a logout before the save kills the successor', async () => {
    const inner = new MemoryRefreshTokenStore();
    const store = spyStore(inner);
    const service = await setup({ refreshTokenStore: store });
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    store.find.mockResolvedValueOnce({ status: 'invalid' });
    store.save.mockImplementationOnce(async record => {
      await service.revokeSession(first.refreshToken);
      await inner.save(record);
    });
    const successor = await service.refreshSession(first.refreshToken);
    await expect(service.refreshSession(successor.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it.each<[string, (r: RefreshTokenRecord) => RefreshTokenRecord]>([
    ['leaves out the deadline', r => ({ ...r, familyExpiresAt: undefined })],
    ['leaves out the audience', r => ({ ...r, session: { ...r.session, audience: undefined } })],
    ['names another family', r => ({ ...r, familyId: 'other' })],
  ])('what consume answers wins over a find that %s', async (_name, change) => {
    const inner = new MemoryRefreshTokenStore();
    const store = spyStore(inner);
    const service = await setup({ refreshTokenStore: store, sessionMaxAge: '10m' });
    const s0 = await service.issueSession('u1', { amr: ['pwd'], audience: 'https://other' });
    store.find.mockImplementation(async (hash, now) => {
      const result = await inner.find(hash, now);
      return result.status === 'ok' ? { status: 'ok', record: change(result.record) } : result;
    });
    const s1 = await service.refreshSession(s0.refreshToken);
    expect(payloadOf(s1.accessToken).aud).toBe('https://other');
    expect(s1.refreshExpiresIn).toBe(600);
    expect(s1.sessionId).toBe(s0.sessionId);
    clock = T0 + 10 * 60 * SEC;
    await expect(service.refreshSession(s1.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('a successor whose token loses the race is never handed out and dies with the family', async () => {
    const inner = new MemoryRefreshTokenStore();
    const store = spyStore(inner);
    const service = await setup({ refreshTokenStore: store });
    const { refreshToken, sessionId } = await service.issueSession('u1', { amr: ['pwd'] });
    const results = await Promise.allSettled(
      Array.from({ length: 20 }, () => service.refreshSession(refreshToken)),
    );
    expect(results.filter(r => r.status === 'fulfilled')).toHaveLength(1);
    for (const r of results) {
      if (r.status === 'rejected') expect(r.reason).toBeInstanceOf(UnauthorizedException);
    }
    for (const [record] of store.save.mock.calls) {
      expect(record.familyId).toBe(sessionId);
      expect(await inner.consume(record.tokenHash, clock)).toEqual({ status: 'invalid' });
    }
  });

  it('the token is used up only once its successor is saved', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    const { refreshToken } = await service.issueSession('u1', { amr: ['pwd'] });
    await service.refreshSession(refreshToken);
    expect(store.save).toHaveBeenCalledTimes(2);
    expect(store.consume).toHaveBeenCalledTimes(1);
    expect(store.save.mock.invocationCallOrder[1]).toBeLessThan(
      store.consume.mock.invocationCallOrder[0]!,
    );
  });
});

const payloadOf = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()) as Record<string, number>;

describe('AuthenticationService access iat/exp follow AUTH_CLOCK', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('issueSession: iat is floor(AUTH_CLOCK / 1000), not Date.now, and exp - iat is expiresIn', async () => {
    const service = await setup();
    clock = Date.UTC(2040, 5, 1) + 123_456; // far from the wall clock, not on a second boundary
    const session = await service.issueSession('u1', { amr: ['pwd'] });
    const p = payloadOf(session.accessToken);
    expect(p.iat).toBe(Math.floor(clock / 1000));
    expect(p.exp - p.iat).toBe(session.expiresIn);
    expect(p.exp - p.iat).toBe(900);
  });

  it('refreshSession: a slow consume cannot push exp past familyExpiresAt', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(T0);
    const inner = new MemoryRefreshTokenStore();
    const slow: RefreshTokenStore = {
      save: record => inner.save(record),
      find: (hash, now) => inner.find(hash, now),
      consume: async (hash, now) => {
        const result = await inner.consume(hash, now);
        vi.setSystemTime(Date.now() + 3000); // the store took 3 s of wall time
        return result;
      },
      revokeFamily: id => inner.revokeFamily(id),
      revokeSubject: subject => inner.revokeSubject(subject),
    };
    const service = await setup({ refreshTokenStore: slow, sessionMaxAge: '10m' });
    const s0 = await service.issueSession('u1', { amr: ['pwd'] });
    const familyExpiresAt = T0 + 10 * 60 * SEC;

    clock = familyExpiresAt - 5000;
    vi.setSystemTime(clock);
    const s1 = await service.refreshSession(s0.refreshToken);
    const p = payloadOf(s1.accessToken);
    expect(s1.expiresIn).toBe(5);
    expect(p.iat).toBe(Math.floor(clock / 1000));
    expect(p.exp - p.iat).toBe(s1.expiresIn);
    expect(p.exp * 1000).toBeLessThanOrEqual(familyExpiresAt);
  });
});

describe('AuthenticationService.revokeSession and revokeAllSessions', () => {
  it('revokeSession revokes the whole family (logout)', async () => {
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    const second = await service.refreshSession(first.refreshToken);
    const other = await service.issueSession('u1', { amr: ['pwd'] });

    await service.revokeSession(second.refreshToken);
    await expect(service.refreshSession(second.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    await expect(service.refreshSession(other.refreshToken)).resolves.toBeDefined();
  });

  it('revokeSession with an already rotated token revokes the family too', async () => {
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    const second = await service.refreshSession(first.refreshToken);
    await service.revokeSession(first.refreshToken);
    await expect(service.refreshSession(second.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('revokeSession with a used token past its own expiry revokes the family too', async () => {
    const service = await setup({ refreshTokenExpiresIn: '60m' });
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    clock = T0 + 30 * 60 * SEC;
    const second = await service.refreshSession(first.refreshToken);
    clock = T0 + 61 * 60 * SEC;
    await service.revokeSession(first.refreshToken);
    await expect(service.refreshSession(second.refreshToken)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('revokeSession on garbage or unknown tokens resolves without error', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    for (const garbage of [undefined, 123, '', 'x'.repeat(10_000_000), 'a'.repeat(42) + '=']) {
      await expect(service.revokeSession(garbage)).resolves.toBeUndefined();
    }
    expect(storeCalls(store)).toBe(0);

    await expect(service.revokeSession('a'.repeat(43))).resolves.toBeUndefined();
    expect(store.consume).toHaveBeenCalledTimes(1);
    expect(store.revokeFamily).not.toHaveBeenCalled();
  });

  it("revokeAllSessions revokes all of the subject's families only", async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    const u1a = await service.issueSession('u1', { amr: ['pwd'] });
    const u1b = await service.issueSession('u1', { amr: ['pwd'] });
    const u2 = await service.issueSession('u2', { amr: ['pwd'] });

    await service.revokeAllSessions('u1');
    expect(store.revokeSubject).toHaveBeenCalledWith('u1');
    for (const s of [u1a, u1b]) {
      await expect(service.refreshSession(s.refreshToken)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    }
    await expect(service.refreshSession(u2.refreshToken)).resolves.toBeDefined();
    // A later login works normally.
    const again = await service.issueSession('u1', { amr: ['pwd'] });
    await expect(service.refreshSession(again.refreshToken)).resolves.toBeDefined();
  });

  it('revokeAllSessions validates the subject', async () => {
    const store = spyStore();
    const service = await setup({ refreshTokenStore: store });
    for (const subject of ['', 42, undefined]) {
      await expect(service.revokeAllSessions(subject as never)).rejects.toThrow(
        new Error('invalid session subject'),
      );
    }
    expect(store.revokeSubject).not.toHaveBeenCalled();
  });
});

describe('AuthenticationService.revokeAccessToken', () => {
  const payload = { sub: 'u1', jti: 'jti-1', exp: Math.floor(T0 / SEC) + 900 };

  it('revokeAccessToken without store throws the fixed message', async () => {
    const service = await setup();
    await expect(service.revokeAccessToken(payload)).rejects.toThrow(
      'revocationStore is not configured',
    );
  });

  it('revokeAccessToken with bad payload throws', async () => {
    const service = await setup({ revocationStore: new MemoryTokenRevocationStore() });
    for (const bad of [
      {},
      { exp: 1 },
      { jti: 'x' },
      { jti: '', exp: 1 },
      { jti: 'x', exp: '1' },
      { jti: 'x', exp: NaN },
      { jti: 'x', exp: Infinity },
    ]) {
      await expect(service.revokeAccessToken(bad as never)).rejects.toThrow(
        'payload must have jti and exp',
      );
    }
  });

  it('revokeAccessToken stores jti until (exp + 300)*1000', async () => {
    const revocationStore = new MemoryTokenRevocationStore();
    const revoke = vi.spyOn(revocationStore, 'revoke');
    const service = await setup({ revocationStore });
    await service.revokeAccessToken(payload);
    const until = (payload.exp + 300) * 1000;
    expect(revoke).toHaveBeenCalledWith('jti-1', until);
    await expect(revocationStore.isRevoked('jti-1', until - 1)).resolves.toBe(true);
    await expect(revocationStore.isRevoked('jti-1', until)).resolves.toBe(false);
  });
});
