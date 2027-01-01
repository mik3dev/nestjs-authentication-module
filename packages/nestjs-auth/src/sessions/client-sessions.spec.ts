import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Logger, UnauthorizedException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  keyStoreResolver,
  MemoryKeyStore,
  SIGNING_ALGORITHMS,
  verifyJwt,
} from '@mik3dev/auth-crypto';
import { AuthenticationModule } from '../authentication.module';
import { AuthenticationService } from '../authentication.service';
import type { AuthModuleOptions } from '../interfaces';
import { AUTH_CLOCK } from '../tokens';
import type { AuthEvent } from './auth-events';
import { MemoryRefreshTokenStore, type RefreshTokenRecord } from './refresh-token-store';
import { hashRefreshToken } from './session';

const T0 = Math.floor(Date.now() / 1000) * 1000;
const API = 'https://api-1';

let clock: number;
let keyStore: MemoryKeyStore;
let store: MemoryRefreshTokenStore;
let events: AuthEvent[];

async function setup(overrides: Partial<AuthModuleOptions> = {}): Promise<AuthenticationService> {
  const options: AuthModuleOptions = {
    keyStore,
    issuer: 'test-issuer',
    audience: 'test-audience',
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
    refreshTokenStore: store,
    onAuthEvent: event => void events.push(event),
    ...overrides,
  };
  const ref = await Test.createTestingModule({ imports: [AuthenticationModule.register(options)] })
    .overrideProvider(AUTH_CLOCK)
    .useValue(() => clock)
    .compile();
  return ref.get(AuthenticationService);
}

const verify = (token: string, audience = 'test-audience') =>
  verifyJwt(token, keyStoreResolver(keyStore), {
    issuer: 'test-issuer',
    audience,
    algorithms: SIGNING_ALGORITHMS,
    typ: { values: ['at+jwt'] },
  });

beforeEach(async () => {
  clock = T0;
  events = [];
  store = new MemoryRefreshTokenStore();
  keyStore = await MemoryKeyStore.generate({ gracePeriodMs: 60_000 });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('sessions with a client, an audience and a login id', () => {
  const full = { amr: ['pwd'], clientId: 'app-1', audience: API, loginId: 'login-1' };

  it('puts them in the access token as client_id, aud and sid, and repeats them on every refresh', async () => {
    const service = await setup();
    const first = await service.issueSession('u1', full);
    const second = await service.refreshSession(first.refreshToken, { clientId: 'app-1' });
    const third = await service.refreshSession(second.refreshToken, { clientId: 'app-1' });
    for (const session of [first, second, third]) {
      expect(await verify(session.accessToken, API)).toMatchObject({
        sub: 'u1',
        client_id: 'app-1',
        aud: API,
        sid: 'login-1',
      });
    }
  });

  it('without them: the module audience, no client_id, no sid, and the store sees them as not given', async () => {
    const save = vi.spyOn(store, 'save');
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    const second = await service.refreshSession(first.refreshToken);
    for (const session of [first, second]) {
      const claims = await verify(session.accessToken);
      expect(claims).not.toHaveProperty('client_id');
      expect(claims).not.toHaveProperty('sid');
    }
    const { session } = save.mock.calls[0]?.[0] as RefreshTokenRecord;
    expect(Object.keys(session)).toEqual(
      expect.arrayContaining(['clientId', 'audience', 'loginId']),
    );
    expect(session).toMatchObject({
      clientId: undefined,
      audience: undefined,
      loginId: undefined,
    });
  });

  it('a new module audience applies on refresh, except to a session that was given its own', async () => {
    const before = await setup();
    const plain = await before.issueSession('u1', { amr: ['pwd'] });
    const own = await before.issueSession('u1', { amr: ['pwd'], audience: API });
    const after = await setup({ audience: 'new-audience' });
    const plainAgain = await after.refreshSession(plain.refreshToken);
    const ownAgain = await after.refreshSession(own.refreshToken);
    await expect(verify(plainAgain.accessToken, 'new-audience')).resolves.toBeDefined();
    await expect(verify(ownAgain.accessToken, API)).resolves.toBeDefined();
  });

  it.each([
    ['missing', {}],
    ['null', { clientId: null, audience: null, loginId: null }],
  ])('a stored session where the three are %s refreshes as one without them', async (_, stored) => {
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    // What a session saved by an older version, or a store with SQL columns, gives back.
    const older = { subject: 'u1', amr: ['pwd'], authTimeSec: 1, claims: {}, ...stored } as never;
    const consume = store.consume.bind(store);
    vi.spyOn(store, 'consume').mockImplementation(async (hash, now) => {
      const result = await consume(hash, now);
      return result.status === 'ok'
        ? { ...result, record: { ...result.record, session: older } }
        : result;
    });
    const claims = await verify((await service.refreshSession(first.refreshToken)).accessToken);
    expect(claims).not.toHaveProperty('client_id');
    expect(claims).not.toHaveProperty('sid');
  });

  it.each(['clientId', 'audience', 'loginId'])(
    'rejects an invalid %s and stores nothing',
    async name => {
      const save = vi.spyOn(store, 'save');
      const service = await setup();
      for (const value of ['', null, 42, ['app-1'], {}]) {
        const options = { amr: ['pwd'], [name]: value } as never;
        await expect(service.issueSession('u1', options)).rejects.toThrow(
          new Error(`invalid ${name}`),
        );
        await expect(service.issueAccessToken('u1', options)).rejects.toThrow(
          new Error(`invalid ${name}`),
        );
      }
      expect(save).not.toHaveBeenCalled();
    },
  );
});

describe('what a session returns', () => {
  it('sessionId, jti, exp and scope match the token, the event and the store', async () => {
    const save = vi.spyOn(store, 'save');
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd'], scope: ['read', 'write'] });
    clock += 60_000;
    const second = await service.refreshSession(first.refreshToken);
    for (const [i, session] of [first, second].entries()) {
      const claims = await verify(session.accessToken);
      expect(session).toMatchObject({ jti: claims.jti, exp: claims.exp, scope: 'read write' });
      expect(save.mock.calls[i]?.[0].familyId).toBe(session.sessionId);
      expect(events[i]).toMatchObject({ sessionId: session.sessionId });
    }
    expect(second.sessionId).toBe(first.sessionId);
    expect(second.jti).not.toBe(first.jti);
  });

  it('has no scope key without a scope', async () => {
    const service = await setup();
    expect(await service.issueSession('u1', { amr: ['pwd'] })).not.toHaveProperty('scope');
    expect(await service.issueAccessToken('u1')).not.toHaveProperty('scope');
  });
});

describe('reserved names in claims', () => {
  it.each([
    ['iss', ''],
    ['sub', ''],
    ['exp', ''],
    ['iat', ''],
    ['nbf', ''],
    ['jti', ''],
    ['token_use', ''],
    ['cnf', ''],
    ['aud', ': use the audience option'],
    ['amr', ': use the amr option'],
    ['auth_time', ': use the authTimeSec option'],
    ['scope', ': use the scope option'],
    ['roles', ': use the roles option'],
    ['sid', ': use the loginId option'],
    ['client_id', ': use the clientId option'],
  ])('"%s" throws at issue and names the option that sets it', async (name, hint) => {
    const save = vi.spyOn(store, 'save');
    const service = await setup();
    const error = new Error(`claim "${name}" is reserved${hint}`);
    const options = { amr: ['pwd'], claims: { tenant: 't1', [name]: 'x' } };
    await expect(service.issueSession('u1', options)).rejects.toThrow(error);
    await expect(service.issueAccessToken('u1', options)).rejects.toThrow(error);
    expect(save).not.toHaveBeenCalled();
  });
});

describe('AuthenticationService.issueAccessToken', () => {
  it('returns a token the guards accept, stores nothing and emits nothing', async () => {
    const save = vi.spyOn(store, 'save');
    const service = await setup();
    const token = await service.issueAccessToken('app-1', {
      clientId: 'app-1',
      audience: API,
      scope: 'reports:read',
      claims: { tenant: 't1' },
    });
    const claims = await verify(token.accessToken, API);
    expect(claims).toEqual({
      iss: 'test-issuer',
      aud: API,
      sub: 'app-1',
      client_id: 'app-1',
      scope: 'reports:read',
      tenant: 't1',
      iat: T0 / 1000,
      exp: T0 / 1000 + 900,
      jti: token.jti,
    });
    expect(token).toEqual({
      accessToken: token.accessToken,
      tokenType: 'Bearer',
      expiresIn: 900,
      jti: claims.jti,
      exp: claims.exp,
      scope: 'reports:read',
    });
    expect(save).not.toHaveBeenCalled();
    expect(events).toEqual([]);
  });

  it('has amr and auth_time only when they say something', async () => {
    const service = await setup();
    const claimsFor = async (options?: object) =>
      verify((await service.issueAccessToken('u1', options)).accessToken);
    const none = await claimsFor();
    expect(none).not.toHaveProperty('amr');
    expect(none).not.toHaveProperty('auth_time');
    const time = await claimsFor({ authTimeSec: 5 });
    expect(time).not.toHaveProperty('amr');
    expect(time.auth_time).toBe(5);
    expect(await claimsFor({ amr: ['pwd'] })).toMatchObject({ amr: ['pwd'], auth_time: T0 / 1000 });
  });

  it('is not shortened by sessionMaxAge', async () => {
    const service = await setup({ sessionMaxAge: '1m' });
    expect((await service.issueAccessToken('u1')).expiresIn).toBe(900);
  });

  it.each([
    ['', {}, 'invalid session subject'],
    ['u1', { amr: [] }, 'invalid amr'],
    ['u1', { role: 'admin' }, 'unknown session option "role"'],
    ['u1', { authTimeSec: -1 }, 'invalid authTimeSec'],
    ['u1', ['admin'], 'session options must be an object'],
    ['u1', 'admin', 'session options must be an object'],
    ['u1', null, 'session options must be an object'],
  ])('rejects %j with %j', async (subject, options, message) => {
    const service = await setup();
    await expect(service.issueAccessToken(subject, options as never)).rejects.toThrow(
      new Error(message),
    );
  });
});

describe('the client of a refresh token', () => {
  const login = (service: AuthenticationService, clientId?: string) =>
    service.issueSession('u1', { amr: ['pwd'], clientId });
  const outcome = (promise: Promise<unknown>) =>
    promise.then(
      () => 'ok',
      (e: Error) => (e instanceof UnauthorizedException ? e.message : `not a 401: ${e.message}`),
    );
  const NOT_THE_CLIENT = [
    undefined,
    null,
    'undefined',
    'null',
    '',
    'app-2',
    'APP-1',
    42,
    ['app-1'],
    {},
    new String('app-1'),
  ];
  let warn: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
  });

  it('refreshes for the client it was issued to, and without one when it has none', async () => {
    const service = await setup();
    const mine = await login(service, 'app-1');
    const plain = await login(service);
    const legacy = await login(service);
    await expect(
      service.refreshSession(mine.refreshToken, { clientId: 'app-1' }),
    ).resolves.toBeDefined();
    await expect(
      service.refreshSession(plain.refreshToken, { clientId: undefined }),
    ).resolves.toBeDefined();
    await expect(service.refreshSession(legacy.refreshToken)).resolves.toBeDefined();
    expect(warn).not.toHaveBeenCalled();
  });

  it('refuses anyone else with a live token: 401, nothing used up, no event, and the owner still refreshes', async () => {
    const service = await setup();
    const mine = await login(service, 'app-1');
    const consume = vi.spyOn(store, 'consume');
    const revokeFamily = vi.spyOn(store, 'revokeFamily');
    events.length = 0;
    for (const clientId of NOT_THE_CLIENT) {
      expect(await outcome(service.refreshSession(mine.refreshToken, { clientId }))).toBe(
        'Unauthorized',
      );
    }
    expect(await outcome(service.refreshSession(mine.refreshToken))).toBe('Unauthorized');
    expect(consume).not.toHaveBeenCalled();
    expect(revokeFamily).not.toHaveBeenCalled();
    expect(events).toEqual([]);
    await expect(
      service.refreshSession(mine.refreshToken, { clientId: 'app-1' }),
    ).resolves.toBeDefined();
  });

  it('refuses any client for a session that has none, and leaves it alive', async () => {
    const service = await setup();
    const plain = await login(service);
    for (const clientId of NOT_THE_CLIENT.slice(1)) {
      expect(await outcome(service.refreshSession(plain.refreshToken, { clientId }))).toBe(
        'Unauthorized',
      );
    }
    await expect(service.refreshSession(plain.refreshToken)).resolves.toBeDefined();
  });

  it('a used token presented by someone else does not end the session of its owner', async () => {
    const service = await setup();
    const first = await login(service, 'app-1');
    const second = await service.refreshSession(first.refreshToken, { clientId: 'app-1' });
    events.length = 0;
    for (const clientId of NOT_THE_CLIENT) {
      expect(await outcome(service.refreshSession(first.refreshToken, { clientId }))).toBe(
        'Unauthorized',
      );
    }
    expect(events).toEqual([]);
    await expect(
      service.refreshSession(second.refreshToken, { clientId: 'app-1' }),
    ).resolves.toBeDefined();
  });

  it.each([
    ['its own client', 'app-1', 'app-1'],
    ['no client, for a session without one', undefined, undefined],
    ['some client, for a session without one', undefined, 'app-1'],
  ])(
    'a used token presented by %s is a replay and ends the session',
    async (_, issued, clientId) => {
      const service = await setup();
      const first = await login(service, issued);
      const second = await service.refreshSession(first.refreshToken, { clientId: issued });
      events.length = 0;
      expect(await outcome(service.refreshSession(first.refreshToken, { clientId }))).toBe(
        'Unauthorized',
      );
      expect(events).toEqual([
        { type: 'refresh.reused', at: T0, sessionId: first.sessionId, subject: 'u1' },
      ]);
      expect(await outcome(service.refreshSession(second.refreshToken, { clientId: issued }))).toBe(
        'Unauthorized',
      );
      expect(warn.mock.calls).toEqual([['Refresh token reuse detected']]);
    },
  );

  it.each([
    ['missing', {}],
    ['undefined', { clientId: undefined }],
    ['null', { clientId: null }],
    ['empty', { clientId: '' }],
  ])(
    'a store whose used token has a client that is %s still ends the session',
    async (_, extra) => {
      const used = { status: 'reused', familyId: 'f1', subject: 'u1', ...extra } as never;
      vi.spyOn(store, 'find').mockResolvedValue(used);
      vi.spyOn(store, 'consume').mockResolvedValue(used);
      const revokeFamily = vi.spyOn(store, 'revokeFamily');
      const service = await setup();
      for (const options of [
        undefined,
        { clientId: undefined },
        { clientId: 'app-1' },
        { clientId: '' },
      ]) {
        revokeFamily.mockClear();
        expect(await outcome(service.refreshSession('a'.repeat(43), options))).toBe('Unauthorized');
        expect(revokeFamily).toHaveBeenCalledWith('f1');
      }
    },
  );

  it('a store whose find does not report a used token still detects the replay', async () => {
    const service = await setup();
    const first = await login(service, 'app-1');
    const second = await service.refreshSession(first.refreshToken, { clientId: 'app-1' });
    vi.spyOn(store, 'find').mockResolvedValue({ status: 'invalid' });
    expect(await outcome(service.refreshSession(first.refreshToken, { clientId: 'app-2' }))).toBe(
      'Unauthorized',
    );
    expect(events.some(e => e.type === 'refresh.reused')).toBe(false);
    expect(await outcome(service.refreshSession(first.refreshToken, { clientId: 'app-1' }))).toBe(
      'Unauthorized',
    );
    expect(events.some(e => e.type === 'refresh.reused')).toBe(true);
    vi.mocked(store.find).mockRestore();
    expect(await outcome(service.refreshSession(second.refreshToken, { clientId: 'app-1' }))).toBe(
      'Unauthorized',
    );
  });

  it('a live token that find misses: another client cannot end the session with revokeSession', async () => {
    const service = await setup();
    const mine = await login(service, 'app-1');
    vi.spyOn(store, 'find').mockResolvedValue({ status: 'invalid' });
    const revokeFamily = vi.spyOn(store, 'revokeFamily');
    events.length = 0;
    await service.revokeSession(mine.refreshToken, { clientId: 'app-2' });
    expect(revokeFamily).not.toHaveBeenCalled();
    expect(events).toEqual([]);
  });

  it('a live token that find misses: its client refreshes, another one gets a 401 but uses it up', async () => {
    const service = await setup();
    const mine = await login(service, 'app-1');
    vi.spyOn(store, 'find').mockResolvedValue({ status: 'invalid' });
    const next = await service.refreshSession(mine.refreshToken, { clientId: 'app-1' });
    events.length = 0;
    expect(await outcome(service.refreshSession(next.refreshToken, { clientId: 'app-2' }))).toBe(
      'Unauthorized',
    );
    expect(events).toEqual([]);
    vi.mocked(store.find).mockRestore();
    expect(await store.find(hashRefreshToken(next.refreshToken), T0)).toMatchObject({
      status: 'reused',
    });
  });

  it('a live record with an empty client matches nobody', async () => {
    const service = await setup();
    const { refreshToken } = await login(service, 'app-1');
    const live = await store.find(hashRefreshToken(refreshToken), T0);
    if (live.status !== 'ok') throw new Error('expected a live token');
    live.record.session.clientId = '';
    vi.spyOn(store, 'find').mockResolvedValue(live);
    const consume = vi.spyOn(store, 'consume');
    for (const clientId of [...NOT_THE_CLIENT, 'app-1']) {
      expect(await outcome(service.refreshSession(refreshToken, { clientId }))).toBe(
        'Unauthorized',
      );
    }
    expect(consume).not.toHaveBeenCalled();
  });

  it('logout with a client tolerates a store whose record has no session', async () => {
    const service = await setup();
    const { refreshToken, sessionId } = await login(service);
    const live = { status: 'ok', record: { familyId: sessionId } } as never;
    vi.spyOn(store, 'find').mockResolvedValue(live);
    vi.spyOn(store, 'consume').mockResolvedValue(live);
    const revokeFamily = vi.spyOn(store, 'revokeFamily');
    await service.revokeSession(refreshToken, { clientId: 'app-1' });
    expect(revokeFamily).not.toHaveBeenCalled();
    await service.revokeSession(refreshToken, { clientId: undefined });
    expect(revokeFamily).toHaveBeenCalledWith(sessionId);
  });

  it.each([
    ['an empty audience', { audience: '' }],
    ['a list as audience', { audience: ['https://api-2'] }],
    ['a number as subject', { subject: 7 }],
    ['no subject', { subject: undefined }],
  ])('a store that gives back %s fails the refresh and leaves the token unused', async (_, broken) => {
    const service = await setup();
    const { refreshToken } = await service.issueSession('u1', {
      amr: ['pwd'],
      audience: 'https://api-2',
    });
    const find = store.find.bind(store);
    vi.spyOn(store, 'find').mockImplementationOnce(async (hash, now) => {
      const result = await find(hash, now);
      if (result.status !== 'ok') throw new Error('expected a live token');
      const session = { ...result.record.session, ...broken } as never;
      return { status: 'ok', record: { ...result.record, session } };
    });
    const consume = vi.spyOn(store, 'consume');
    await expect(service.refreshSession(refreshToken)).rejects.toThrow(
      'the refresh token store returned an invalid session',
    );
    expect(consume).not.toHaveBeenCalled();
    // A client that retries is not taken for a thief.
    expect(await outcome(service.refreshSession(refreshToken))).toBe('ok');
    expect(events.filter(e => e.type === 'refresh.reused')).toEqual([]);
  });

  it('two refreshes at once by the right client: one wins, the other is a replay', async () => {
    const service = await setup();
    const { refreshToken } = await login(service, 'app-1');
    const both = [1, 2].map(() =>
      outcome(service.refreshSession(refreshToken, { clientId: 'app-1' })),
    );
    expect((await Promise.all(both)).sort()).toEqual(['Unauthorized', 'ok']);
    expect(events.filter(e => e.type === 'refresh.reused')).toHaveLength(1);
  });

  it('an error of find propagates and the token is not used up', async () => {
    const service = await setup();
    const { refreshToken } = await login(service);
    const down = new Error('store down');
    vi.spyOn(store, 'find').mockRejectedValueOnce(down);
    await expect(service.refreshSession(refreshToken)).rejects.toBe(down);
    await expect(service.refreshSession(refreshToken)).resolves.toBeDefined();
  });

  it('logs a mismatch at most once per 30 s, without ids', async () => {
    const service = await setup();
    const { refreshToken } = await login(service, 'app-1');
    const attempt = () => outcome(service.refreshSession(refreshToken, { clientId: 'app-2' }));
    await attempt();
    await attempt();
    clock = T0 + 29_999;
    await attempt();
    expect(warn.mock.calls).toEqual([['Refresh refused: client mismatch']]);
    clock = T0 + 30_000;
    await attempt();
    expect(warn).toHaveBeenCalledTimes(2);
    clock = T0 - 3_600_000; // the clock stepped back: the warning does not wait for it to catch up
    await attempt();
    expect(warn).toHaveBeenCalledTimes(3);
  });

  it('logout with a client: a mismatch does nothing, the right one ends the session', async () => {
    const service = await setup();
    const first = await login(service, 'app-1');
    const second = await service.refreshSession(first.refreshToken, { clientId: 'app-1' });
    const consume = vi.spyOn(store, 'consume');
    events.length = 0;
    for (const clientId of NOT_THE_CLIENT) {
      for (const { refreshToken } of [first, second]) {
        await expect(service.revokeSession(refreshToken, { clientId })).resolves.toBeUndefined();
      }
    }
    expect(consume).not.toHaveBeenCalled();
    expect(events).toEqual([]);
    await service.revokeSession(second.refreshToken, { clientId: 'app-1' });
    expect(events).toEqual([
      { type: 'session.revoked', at: T0, sessionId: first.sessionId, subject: 'u1' },
    ]);
    expect(await outcome(service.refreshSession(second.refreshToken, { clientId: 'app-1' }))).toBe(
      'Unauthorized',
    );
  });

  it('logout without the second argument ends the session of whoever holds the token', async () => {
    const service = await setup();
    const { refreshToken } = await login(service, 'app-1');
    const find = vi.spyOn(store, 'find');
    await service.revokeSession(refreshToken);
    expect(find).not.toHaveBeenCalled();
    expect(await outcome(service.refreshSession(refreshToken, { clientId: 'app-1' }))).toBe(
      'Unauthorized',
    );
  });

  it('a mistyped option is an error of the code, before the token is looked at', async () => {
    const service = await setup();
    const { refreshToken } = await login(service, 'app-1');
    const options = { client_id: 'app-1' } as never;
    const error = new Error('unknown client option "client_id"');
    await expect(service.refreshSession(refreshToken, options)).rejects.toThrow(error);
    await expect(service.revokeSession(refreshToken, options)).rejects.toThrow(error);
    for (const wrong of ['app-1', ['app-1'], null] as never[]) {
      const message = new Error('client options must be an object');
      await expect(service.refreshSession(refreshToken, wrong)).rejects.toThrow(message);
      await expect(service.revokeSession(refreshToken, wrong)).rejects.toThrow(message);
    }
    await expect(
      service.refreshSession(refreshToken, { clientId: 'app-1' }),
    ).resolves.toBeDefined();
  });
});
