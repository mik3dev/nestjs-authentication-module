import { AsyncLocalStorage } from 'node:async_hooks';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Logger, Module, UnauthorizedException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { MemoryKeyStore } from '@mik3dev/auth-crypto';
import { AuthenticationModule } from '../authentication.module';
import { AuthenticationService } from '../authentication.service';
import type { AuthModuleOptions } from '../interfaces';
import { AUTH_CLOCK } from '../tokens';
import type { AuthEvent } from './auth-events';
import { MemoryRefreshTokenStore } from './refresh-token-store';
import { hashRefreshToken, newRefreshToken } from './session';
import { MemoryTokenRevocationStore } from './token-revocation-store';

const T0 = Math.floor(Date.now() / 1000) * 1000;
const FAILED = 'Auth event listener failed';

let clock: number;
let events: AuthEvent[];
let store: MemoryRefreshTokenStore;
let baseOptions: AuthModuleOptions;

async function setup(overrides: Partial<AuthModuleOptions> = {}): Promise<AuthenticationService> {
  const ref = await Test.createTestingModule({
    imports: [AuthenticationModule.register({ ...baseOptions, ...overrides })],
  })
    .overrideProvider(AUTH_CLOCK)
    .useValue(() => clock)
    .compile();
  return ref.get(AuthenticationService);
}

/** The family id the store keeps for a refresh token, read without consuming it. */
function familyOf(refreshToken: string): string {
  const tokens = (store as unknown as { tokens: Map<string, { familyId: string }> }).tokens;
  return tokens.get(hashRefreshToken(refreshToken))!.familyId;
}

beforeEach(async () => {
  clock = T0;
  events = [];
  store = new MemoryRefreshTokenStore();
  baseOptions = {
    keyStore: await MemoryKeyStore.generate({ gracePeriodMs: 60_000 }),
    issuer: 'test-issuer',
    audience: 'test-audience',
    accessTokenExpiresIn: '15m',
    refreshTokenExpiresIn: '7d',
    refreshTokenStore: store,
    revocationStore: new MemoryTokenRevocationStore(),
    onAuthEvent: event => {
      events.push(event);
    },
  };
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('onAuthEvent: what is reported', () => {
  it('links a login to its refreshes with one sessionId', async () => {
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd', 'otp'] });
    const sessionId = familyOf(first.refreshToken);
    clock = T0 + 5000;
    await service.refreshSession(first.refreshToken);

    expect(events).toEqual([
      { type: 'session.issued', at: T0, sessionId, subject: 'u1', amr: ['pwd', 'otp'] },
      { type: 'session.refreshed', at: T0 + 5000, sessionId, subject: 'u1' },
    ]);
  });

  it('never carries tokens, token hashes or custom claims', async () => {
    const service = await setup();
    const first = await service.issueSession('u1', {
      amr: ['pwd'],
      scope: 'scope-value',
      roles: ['role-value'],
      claims: { tenant: 'claim-value' },
    });
    const second = await service.refreshSession(first.refreshToken);
    await service.refreshSession(first.refreshToken).catch(() => undefined);

    expect(events).toHaveLength(3);
    const seen = JSON.stringify(events);
    for (const s of [first, second]) {
      expect(seen).not.toContain(s.accessToken);
      expect(seen).not.toContain(s.refreshToken);
      expect(seen).not.toContain(hashRefreshToken(s.refreshToken));
    }
    for (const value of ['scope-value', 'role-value', 'claim-value']) {
      expect(seen).not.toContain(value);
    }
  });

  it('reports a reused refresh token once, as refresh.reused, and keeps the plain 401', async () => {
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const service = await setup();
    const first = await service.issueSession('u1', { amr: ['pwd'] });
    const sessionId = familyOf(first.refreshToken);
    await service.refreshSession(first.refreshToken);
    events.length = 0;

    const error = await service.refreshSession(first.refreshToken).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(UnauthorizedException);
    expect((error as Error).message).toBe('Unauthorized');
    expect(events).toEqual([{ type: 'refresh.reused', at: T0, sessionId, subject: 'u1' }]);

    // The family is revoked now: a third attempt is an ordinary invalid token.
    await service.refreshSession(first.refreshToken).catch(() => undefined);
    expect(events).toHaveLength(1);
  });

  it('reports a used token that comes back after its own expiry, but not one that was never used', async () => {
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const service = await setup({ refreshTokenExpiresIn: '60m' });
    const used = await service.issueSession('u1', { amr: ['pwd'] });
    const neverUsed = await service.issueSession('u2', { amr: ['pwd'] });
    const sessionId = familyOf(used.refreshToken);
    clock = T0 + 30 * 60_000;
    await service.refreshSession(used.refreshToken);
    events.length = 0;

    clock = T0 + 61 * 60_000;
    await expect(service.refreshSession(neverUsed.refreshToken)).rejects.toThrow('Unauthorized');
    expect(events).toEqual([]);
    await expect(service.refreshSession(used.refreshToken)).rejects.toThrow('Unauthorized');
    expect(events).toEqual([{ type: 'refresh.reused', at: clock, sessionId, subject: 'u1' }]);
  });

  it('leaves subject out when a custom store does not return it on reuse', async () => {
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    vi.spyOn(store, 'consume').mockResolvedValue({ status: 'reused', familyId: 'f1' } as never);
    const service = await setup();
    await expect(service.refreshSession(newRefreshToken())).rejects.toThrow('Unauthorized');
    await service.revokeSession(newRefreshToken());
    expect(events).toStrictEqual([
      { type: 'refresh.reused', at: T0, sessionId: 'f1' },
      { type: 'session.revoked', at: T0, sessionId: 'f1' },
    ]);
  });

  it('reports the reuse even when revoking the family fails', async () => {
    vi.spyOn(store, 'consume').mockResolvedValue({ status: 'reused', familyId: 'f1' } as never);
    vi.spyOn(store, 'revokeFamily').mockRejectedValue(new Error('store down'));
    const service = await setup();
    await expect(service.refreshSession(newRefreshToken())).rejects.toThrow('store down');
    expect(events.map(e => e.type)).toEqual(['refresh.reused']);
  });

  it('reports a logout once, with a live or an already rotated token', async () => {
    const service = await setup();
    const live = await service.issueSession('u1', { amr: ['pwd'] });
    const rotated = await service.issueSession('u2', { amr: ['pwd'] });
    const ids = [familyOf(live.refreshToken), familyOf(rotated.refreshToken)];
    await service.refreshSession(rotated.refreshToken);
    events.length = 0;

    for (const s of [live, rotated, live]) await service.revokeSession(s.refreshToken);
    expect(events).toEqual([
      { type: 'session.revoked', at: T0, sessionId: ids[0], subject: 'u1' },
      { type: 'session.revoked', at: T0, sessionId: ids[1], subject: 'u2' },
    ]);
  });

  it.each([undefined, null])(
    'logout still revokes when a custom store returns a record whose session is %s',
    async session => {
      const record = { tokenHash: 'h', familyId: 'f1', expiresAt: T0 + 1000, session };
      vi.spyOn(store, 'consume').mockResolvedValue({ status: 'ok', record } as never);
      const revokeFamily = vi.spyOn(store, 'revokeFamily');
      const service = await setup();
      await service.revokeSession(newRefreshToken());
      expect(revokeFamily).toHaveBeenCalledWith('f1');
      expect(events).toStrictEqual([{ type: 'session.revoked', at: T0, sessionId: 'f1' }]);
    },
  );

  it.each([null, 42, { email: 'claim-value' }])(
    'leaves out a subject that is not a string: %j',
    async subject => {
      vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const reused = { status: 'reused', familyId: 'f1', subject };
      vi.spyOn(store, 'consume').mockResolvedValue(reused as never);
      const service = await setup();
      await expect(service.refreshSession(newRefreshToken())).rejects.toThrow('Unauthorized');
      expect(events).toStrictEqual([{ type: 'refresh.reused', at: T0, sessionId: 'f1' }]);
    },
  );

  it('logout ignores a status it does not know from a custom store', async () => {
    vi.spyOn(store, 'consume').mockResolvedValue({ status: 'expired' } as never);
    const revokeFamily = vi.spyOn(store, 'revokeFamily');
    const service = await setup();
    await service.revokeSession(newRefreshToken());
    expect(revokeFamily).not.toHaveBeenCalled();
    expect(events).toEqual([]);
  });

  it('reports revokeAllSessions and revokeAccessToken', async () => {
    const service = await setup();
    await service.revokeAllSessions('u1');
    const exp = T0 / 1000 + 900;
    await service.revokeAccessToken({ sub: 'u1', jti: 'jti-1', exp, email: 'claim-value' });
    await service.revokeAccessToken({ jti: 'jti-2', exp });
    expect(events).toStrictEqual([
      { type: 'session.all_revoked', at: T0, subject: 'u1' },
      { type: 'access_token.revoked', at: T0, jti: 'jti-1', subject: 'u1' },
      { type: 'access_token.revoked', at: T0, jti: 'jti-2' },
    ]);
  });

  it('reports nothing when the operation did not happen', async () => {
    const down = () => Promise.reject(new Error('store down'));
    const service = await setup({
      revocationStore: { revoke: down, isRevoked: () => Promise.resolve(false) },
    });
    const { refreshToken } = await service.issueSession('u1', { amr: ['pwd'] });
    events.length = 0;

    await expect(service.refreshSession('garbage')).rejects.toThrow('Unauthorized');
    await expect(service.refreshSession(newRefreshToken())).rejects.toThrow('Unauthorized');
    await service.revokeSession('garbage');
    await service.revokeSession(newRefreshToken());
    await expect(service.revokeAccessToken({ jti: 'j', exp: T0 / 1000 })).rejects.toThrow('down');
    vi.spyOn(store, 'revokeSubject').mockImplementation(down);
    await expect(service.revokeAllSessions('u1')).rejects.toThrow('store down');
    vi.spyOn(store, 'save').mockImplementation(down);
    await expect(service.issueSession('u1', { amr: ['pwd'] })).rejects.toThrow('store down');
    await expect(service.refreshSession(refreshToken)).rejects.toThrow('store down');
    vi.spyOn(store, 'revokeFamily').mockImplementation(down);
    await expect(service.revokeSession(refreshToken)).rejects.toThrow('store down');

    expect(events).toEqual([]);
  });

  it('reports no refresh once the session is past sessionMaxAge', async () => {
    const service = await setup({ sessionMaxAge: '1h' });
    const { refreshToken } = await service.issueSession('u1', { amr: ['pwd'] });
    clock = T0 + 3_600_000 - 500; // the token is live, but less than 1 s of session is left
    await expect(service.refreshSession(refreshToken)).rejects.toThrow('Unauthorized');
    // The client retries: the token was not used up, so this is no replay.
    await expect(service.refreshSession(refreshToken)).rejects.toThrow('Unauthorized');
    expect(events.map(e => e.type)).toEqual(['session.issued']);
  });

  it('still reports a used token, and still ends the session, in the last second of it', async () => {
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const service = await setup({ sessionMaxAge: '1h' });
    const { refreshToken } = await service.issueSession('u1', { amr: ['pwd'], clientId: 'app-1' });
    const app = { clientId: 'app-1' };
    const second = await service.refreshSession(refreshToken, app);
    clock = T0 + 3_600_000 - 500;
    // Another client's token stays a mismatch, whatever is left.
    await expect(service.refreshSession(second.refreshToken)).rejects.toThrow('Unauthorized');
    await expect(service.refreshSession(refreshToken, app)).rejects.toThrow('Unauthorized');
    await service.revokeSession(second.refreshToken, app); // already revoked: no event
    expect(events.map(e => e.type)).toEqual([
      'session.issued',
      'session.refreshed',
      'refresh.reused',
    ]);
  });

  it('a logout in the last second of the session still ends it', async () => {
    const service = await setup({ sessionMaxAge: '1h' });
    const options = { amr: ['pwd'], clientId: 'app-1' };
    const { refreshToken } = await service.issueSession('u1', options);
    clock = T0 + 3_600_000 - 500;
    await service.revokeSession(refreshToken, { clientId: 'app-1' });
    expect(events.map(e => e.type)).toEqual(['session.issued', 'session.revoked']);
  });
});

describe('onAuthEvent: delivery', () => {
  const failing: Array<[string, () => void | Promise<void>]> = [
    [
      'throws',
      () => {
        throw new Error('secret detail');
      },
    ],
    ['rejects', () => Promise.reject(new Error('secret detail'))],
  ];

  it.each(failing)('a listener that %s never fails the call; warn is throttled', async (_, fn) => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    const service = await setup({ onAuthEvent: fn });
    const { refreshToken } = await service.issueSession('u1', { amr: ['pwd'] });
    await expect(service.refreshSession(refreshToken)).resolves.toBeDefined();
    expect(warn.mock.calls).toEqual([[FAILED]]);

    clock = T0 + 30_000;
    await service.issueSession('u1', { amr: ['pwd'] });
    await new Promise(setImmediate);
    expect(warn.mock.calls).toEqual([[FAILED], [FAILED]]);

    clock = T0 - 3_600_000; // the clock stepped back: the warning does not wait for it to catch up
    await service.issueSession('u1', { amr: ['pwd'] });
    await new Promise(setImmediate);
    expect(warn).toHaveBeenCalledTimes(3);
  });

  it.each(failing)(
    'a listener that %s does not stop a reuse from ending the session',
    async (_, fn) => {
      vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
      const service = await setup({ onAuthEvent: fn });
      const first = await service.issueSession('u1', { amr: ['pwd'] });
      const second = await service.refreshSession(first.refreshToken);
      for (const { refreshToken } of [first, second]) {
        await expect(service.refreshSession(refreshToken)).rejects.toThrow('Unauthorized');
      }
    },
  );

  it('survives a logger that throws while reporting a failed listener', async () => {
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {
      throw new Error('transport closed');
    });
    const unhandled = vi.fn();
    process.on('unhandledRejection', unhandled);
    try {
      const service = await setup({ onAuthEvent: () => Promise.reject(new Error('x')) });
      await service.issueSession('u1', { amr: ['pwd'] });
      await new Promise(setImmediate);
      expect(unhandled).not.toHaveBeenCalled();
    } finally {
      process.off('unhandledRejection', unhandled);
    }
  });

  it('does not wait for the listener', async () => {
    const listener = vi.fn(() => new Promise<void>(() => undefined));
    const service = await setup({ onAuthEvent: listener });
    await expect(service.issueSession('u1', { amr: ['pwd'] })).resolves.toBeDefined();
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it('runs in the async context of the caller', async () => {
    const context = new AsyncLocalStorage<{ ip: string }>();
    const ips: Array<string | undefined> = [];
    const service = await setup({ onAuthEvent: () => void ips.push(context.getStore()?.ip) });
    await Promise.all(
      ['ip-a', 'ip-b'].map(ip =>
        context.run({ ip }, () => service.issueSession('u1', { amr: ['pwd'] })),
      ),
    );
    expect(ips.sort()).toEqual(['ip-a', 'ip-b']);
  });

  it('gives the listener its own copy and no access to the options', async () => {
    const save = vi.spyOn(store, 'save');
    const receivers: unknown[] = [];
    const service = await setup({
      onAuthEvent(this: unknown, event) {
        receivers.push(this);
        if (event.type === 'session.issued') event.amr.push('forged');
      },
    });
    await service.issueSession('u1', { amr: ['pwd'] });
    expect(receivers).toEqual([undefined]);
    expect(save.mock.calls[0][0].session.amr).toEqual(['pwd']);
  });

  it('works with registerAsync and an injected target', async () => {
    const sink = { record: vi.fn() };
    @Module({ providers: [{ provide: 'SINK', useValue: sink }], exports: ['SINK'] })
    class SinkModule {}
    const ref = await Test.createTestingModule({
      imports: [
        AuthenticationModule.registerAsync({
          imports: [SinkModule],
          inject: ['SINK'],
          useFactory: (target: typeof sink) => ({
            ...baseOptions,
            onAuthEvent: (event: AuthEvent) => target.record(event.type),
          }),
        }),
      ],
    }).compile();
    await ref.get(AuthenticationService).issueSession('u1', { amr: ['pwd'] });
    expect(sink.record.mock.calls).toEqual([['session.issued']]);
  });

  it.each([[null], ['log'], [{}], [[]]])('rejects a listener that is not a function: %j', value => {
    expect(() =>
      AuthenticationModule.register({ ...baseOptions, onAuthEvent: value as never }),
    ).toThrow('onAuthEvent must be a function');
  });
});
