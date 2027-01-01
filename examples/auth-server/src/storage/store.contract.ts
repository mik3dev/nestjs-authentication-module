import type { RefreshTokenRecord, RefreshTokenStore, TokenRevocationStore } from '@mik3dev/nestjs-auth';
import { describe, expect, it } from 'vitest';
import type { UsersRepository } from '../users/users.repository.js';

const T0 = 1_800_000_000_000;
const TTL = 3_600_000;

let counter = 0;
const record = (over: Partial<RefreshTokenRecord> = {}): RefreshTokenRecord => {
  counter += 1;
  return {
    tokenHash: `hash-${counter}-${Math.random().toString(16).slice(2)}`,
    familyId: `family-${counter}-${Math.random().toString(16).slice(2)}`,
    expiresAt: T0 + TTL,
    familyExpiresAt: T0 + 2 * TTL,
    session: {
      subject: 'user-1',
      clientId: 'app-1',
      audience: 'https://api-1',
      loginId: 'login-1',
      amr: ['pwd'],
      authTimeSec: T0 / 1000,
      roles: ['admin'],
      claims: { a: 1 },
    },
    ...over,
  };
};

/** Scenarios every RefreshTokenStore must pass (memory and Postgres run the same ones). */
export function refreshTokenStoreContract(make: () => Promise<RefreshTokenStore>): void {
  describe('RefreshTokenStore contract', () => {
    it('save then consume returns the record once, then reports reuse', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      expect(await store.consume(rec.tokenHash, T0)).toEqual({ status: 'ok', record: rec });
      expect(await store.consume(rec.tokenHash, T0 + 1)).toEqual({
        status: 'reused',
        familyId: rec.familyId,
        subject: 'user-1',
        clientId: 'app-1',
      });
    });

    // A refresh saves the new token before it uses up the old one.
    it('saving a successor leaves the token before it usable, and using that one leaves the successor', async () => {
      const store = await make();
      const old = record();
      const next = record({ familyId: old.familyId });
      await store.save(old);
      await store.save(next);
      expect(await store.find(old.tokenHash, T0)).toEqual({ status: 'ok', record: old });
      expect(await store.consume(old.tokenHash, T0)).toEqual({ status: 'ok', record: old });
      expect(await store.consume(next.tokenHash, T0)).toEqual({ status: 'ok', record: next });
    });

    it('a used token of a session without a client brings back none', async () => {
      const store = await make();
      const base = record();
      const session = { ...base.session, clientId: undefined, audience: undefined, loginId: undefined };
      await store.save({ ...base, session });
      expect(await store.consume(base.tokenHash, T0)).toEqual({ status: 'ok', record: { ...base, session } });
      const used = await store.consume(base.tokenHash, T0 + 1);
      expect(used).toMatchObject({ status: 'reused' });
      expect((used as { clientId?: unknown }).clientId).toBeUndefined();
    });

    it('find answers what consume would, in every state, and changes nothing', async () => {
      const store = await make();
      const [live, used, expired, usedExpired, revoked, usedRevoked] = Array.from({ length: 6 }, () => record());
      for (const rec of [live, used, expired, usedExpired, revoked, usedRevoked]) await store.save(rec!);
      for (const rec of [used, usedExpired, usedRevoked]) await store.consume(rec!.tokenHash, T0);
      await store.save(record({ familyId: usedExpired!.familyId, expiresAt: T0 + 2 * TTL }));
      await store.revokeFamily(revoked!.familyId);
      await store.revokeFamily(usedRevoked!.familyId);
      const states: Array<[string, number, string]> = [
        [live!.tokenHash, Number.NaN, 'invalid'],
        [live!.tokenHash, Number.POSITIVE_INFINITY, 'invalid'],
        [live!.tokenHash, Number.NEGATIVE_INFINITY, 'invalid'],
        [live!.tokenHash, T0 + 1, 'ok'],
        [used!.tokenHash, T0 + 1, 'reused'],
        [revoked!.tokenHash, T0 + 1, 'invalid'],
        [usedRevoked!.tokenHash, T0 + 1, 'invalid'],
        ['nope', T0 + 1, 'invalid'],
        [expired!.tokenHash, expired!.expiresAt, 'invalid'],
        [usedExpired!.tokenHash, usedExpired!.expiresAt, 'reused'],
      ];
      for (const [hash, now, status] of states) {
        const found = [await store.find(hash, now), await store.find(hash, now)];
        const consumed = await store.consume(hash, now);
        expect(consumed.status).toBe(status);
        expect(found).toEqual([consumed, consumed]);
      }
    });

    it('keeps familyExpiresAt undefined when the record has none', async () => {
      const store = await make();
      const rest = record({ familyExpiresAt: undefined });
      delete rest.familyExpiresAt;
      await store.save(rest);
      const result = await store.consume(rest.tokenHash, T0);
      expect(result).toEqual({ status: 'ok', record: rest });
    });

    it('keeps fractional milliseconds: expiresAt 1000.5 is expired at 1000.7', async () => {
      const store = await make();
      const rec = record({ expiresAt: 1000.5, familyExpiresAt: 2000.25 });
      const live = record({ expiresAt: 1000.5 });
      await store.save(rec);
      await store.save(live);
      expect(await store.consume(live.tokenHash, 1000.4)).toEqual({ status: 'ok', record: live });
      expect(await store.consume(rec.tokenHash, 1000.7)).toEqual({ status: 'invalid' });
    });

    it('round-trips a NUL character in a claim', async () => {
      const store = await make();
      const base = record();
      const rec = { ...base, session: { ...base.session, claims: { note: 'a\u0000b' } } };
      await store.save(rec);
      expect(await store.consume(rec.tokenHash, T0)).toEqual({ status: 'ok', record: rec });
    });

    it('treats an unknown hash as invalid', async () => {
      const store = await make();
      expect(await store.consume('nope', T0)).toEqual({ status: 'invalid' });
    });

    it('lets exactly one of 20 concurrent consumes win', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      const results = await Promise.all(Array.from({ length: 20 }, () => store.consume(rec.tokenHash, T0)));
      expect(results.filter((r) => r.status === 'ok')).toHaveLength(1);
      expect(results.filter((r) => r.status === 'reused')).toHaveLength(19);
    });

    it('a token that was never used expires at and after expiresAt', async () => {
      const store = await make();
      const fresh = record();
      await store.save(fresh);
      expect(await store.consume(fresh.tokenHash, fresh.expiresAt)).toEqual({ status: 'invalid' });
      expect(await store.consume(fresh.tokenHash, fresh.expiresAt + 1)).toEqual({ status: 'invalid' });
      const last = record();
      await store.save(last);
      expect((await store.consume(last.tokenHash, last.expiresAt - 1)).status).toBe('ok');
    });

    // A thief may hold the live token: the used one is the only sign of it, however old it is.
    it('a used token is reused past its own expiry while its family has a live token', async () => {
      const store = await make();
      const used = record();
      await store.save(used);
      await store.consume(used.tokenHash, T0);
      await store.save(record({ familyId: used.familyId, expiresAt: T0 + 2 * TTL }));
      const reused = { status: 'reused', familyId: used.familyId, subject: 'user-1', clientId: 'app-1' };
      const now = T0 + 2 * TTL - 1;
      expect(await store.find(used.tokenHash, now)).toEqual(reused);
      expect(await store.consume(used.tokenHash, now)).toEqual(reused);
      await store.revokeFamily(used.familyId);
      expect(await store.consume(used.tokenHash, now)).toEqual({ status: 'invalid' });
    });

    it('refuses to save a token with a non-finite expiresAt', async () => {
      const store = await make();
      for (const expiresAt of [Number.NaN, Number.POSITIVE_INFINITY]) {
        await expect(store.save(record({ expiresAt }))).rejects.toThrow('expiresAt must be a finite number');
      }
    });

    it('does not burn a token on a non-finite clock', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      expect(await store.consume(rec.tokenHash, Number.NaN)).toEqual({ status: 'invalid' });
      expect(await store.consume(rec.tokenHash, Number.POSITIVE_INFINITY)).toEqual({ status: 'invalid' });
      expect((await store.consume(rec.tokenHash, T0)).status).toBe('ok');
    });

    it('re-saving a hash does not reset its consumed state', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      await store.consume(rec.tokenHash, T0);
      await store.save(rec);
      expect((await store.consume(rec.tokenHash, T0 + 1)).status).toBe('reused');
    });

    it('revokeFamily kills consumed and live tokens and any saved later', async () => {
      const store = await make();
      const first = record();
      await store.save(first);
      await store.consume(first.tokenHash, T0);
      const second = record({ familyId: first.familyId });
      await store.save(second);
      await store.revokeFamily(first.familyId);
      expect(await store.consume(first.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      expect(await store.consume(second.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      const late = record({ familyId: first.familyId });
      await store.save(late);
      expect(await store.consume(late.tokenHash, T0 + 2)).toEqual({ status: 'invalid' });
    });

    it('revokeFamily leaves other families alone', async () => {
      const store = await make();
      const a = record();
      const b = record();
      await store.save(a);
      await store.save(b);
      await store.revokeFamily(a.familyId);
      expect((await store.consume(b.tokenHash, T0)).status).toBe('ok');
    });

    it('revokeSubject kills the existing families of the subject, not a later login or other subjects', async () => {
      const store = await make();
      const mine = record();
      const consumed = record();
      const other = record({ session: { ...record().session, subject: 'user-2' } });
      await store.save(mine);
      await store.save(consumed);
      await store.save(other);
      await store.consume(consumed.tokenHash, T0);
      await store.revokeSubject('user-1');
      expect(await store.consume(mine.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      expect(await store.consume(consumed.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      expect((await store.consume(other.tokenHash, T0 + 1)).status).toBe('ok');
      const later = record();
      await store.save(later);
      expect((await store.consume(later.tokenHash, T0 + 2)).status).toBe('ok');
    });

    it('revokeSubject catches a successor saved after the revoke into a family it revoked', async () => {
      const store = await make();
      const first = record();
      await store.save(first);
      await store.consume(first.tokenHash, T0); // in flight: consumed, successor not saved yet
      await store.revokeSubject('user-1');
      const successor = record({ familyId: first.familyId });
      await store.save(successor);
      expect(await store.consume(successor.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
    });
  });
}

/** Scenarios every TokenRevocationStore must pass. */
export function tokenRevocationStoreContract(make: () => Promise<TokenRevocationStore>): void {
  describe('TokenRevocationStore contract', () => {
    it('is revoked before expiresAt and not at or after it', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-1', T0)).toBe(true);
      expect(await store.isRevoked('jti-1', T0 + 999)).toBe(true);
      expect(await store.isRevoked('jti-1', T0 + 1000)).toBe(false);
      expect(await store.isRevoked('jti-1', T0 + 5000)).toBe(false);
    });

    it('keeps fractional milliseconds', async () => {
      const store = await make();
      await store.revoke('jti-f', 1000.5);
      expect(await store.isRevoked('jti-f', 1000.4)).toBe(true);
      expect(await store.isRevoked('jti-f', 1000.7)).toBe(false);
    });

    it('does not revoke other ids', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-2', T0)).toBe(false);
    });

    it('keeps the latest expiry when revoked twice', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 5000);
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-1', T0 + 4000)).toBe(true);
    });

    it('rejects a non-finite expiresAt', async () => {
      const store = await make();
      await expect(store.revoke('jti-1', Number.NaN)).rejects.toThrow();
      await expect(store.revoke('jti-1', Number.POSITIVE_INFINITY)).rejects.toThrow();
    });

    it('stays revoked on a non-finite clock (fail closed)', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-1', Number.NaN)).toBe(true);
      expect(await store.isRevoked('jti-2', Number.NaN)).toBe(false);
    });
  });
}

/** Scenarios every UsersRepository must pass. */
export function usersRepositoryContract(make: () => Promise<UsersRepository>): void {
  describe('UsersRepository contract', () => {
    const input = (email: string) => ({ email, passwordHash: 'hash-1' });

    it('creates with defaults, normalizes the email, and finds by email and id', async () => {
      const repo = await make();
      const user = await repo.create({ ...input(' A@X.com '), roles: ['admin'], scopes: ['read'] });
      if (user === 'duplicate') throw new Error('unexpected duplicate');
      expect(user).toMatchObject({ email: 'a@x.com', roles: ['admin'], scopes: ['read'], banned: false });
      expect(user.id).toMatch(/^[0-9a-f-]{36}$/);
      expect(await repo.findByEmail(' A@X.COM ')).toEqual(user);
      expect(await repo.findById(user.id)).toEqual(user);
      expect(await repo.findByEmail('none@x.com')).toBeUndefined();
      expect(await repo.findById('nope')).toBeUndefined();
    });

    it('defaults roles and scopes to empty arrays', async () => {
      const repo = await make();
      expect(await repo.create(input('b@x.com'))).toMatchObject({ roles: [], scopes: [] });
    });

    it('returns duplicate after normalization', async () => {
      const repo = await make();
      await repo.create(input('a@x.com'));
      expect(await repo.create(input('  A@X.COM '))).toBe('duplicate');
    });

    it('persists updatePasswordHash and setBanned, and ignores an unknown id', async () => {
      const repo = await make();
      const user = await repo.create(input('a@x.com'));
      if (user === 'duplicate') throw new Error('unexpected duplicate');
      expect(await repo.updatePasswordHash(user.id, 'hash-1', 'hash-2')).toBe(true);
      await repo.setBanned(user.id, true);
      expect(await repo.findById(user.id)).toMatchObject({ passwordHash: 'hash-2', banned: true });
      expect(await repo.updatePasswordHash('nope', 'hash-1', 'h')).toBe(false);
      await expect(repo.setBanned('nope', true)).resolves.toBeUndefined();
    });

    it('updatePasswordHash writes nothing over a hash that is not the verified one', async () => {
      const repo = await make();
      const user = await repo.create(input('a@x.com'));
      if (user === 'duplicate') throw new Error('unexpected duplicate');
      expect(await repo.updatePasswordHash(user.id, 'hash-0', 'hash-2')).toBe(false);
      expect((await repo.findById(user.id))?.passwordHash).toBe('hash-1');
    });
  });
}
