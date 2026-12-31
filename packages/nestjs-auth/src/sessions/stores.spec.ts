import { randomUUID } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { MemoryRefreshTokenStore, type RefreshTokenRecord } from './refresh-token-store';
import { MemoryTokenRevocationStore } from './token-revocation-store';

function record(overrides: Partial<RefreshTokenRecord> = {}): RefreshTokenRecord {
  return {
    tokenHash: 'h1',
    familyId: 'f1',
    expiresAt: 10_000,
    session: {
      subject: 'u1',
      clientId: 'app-1',
      audience: 'https://api-1',
      loginId: 'login-1',
      amr: ['pwd'],
      authTimeSec: 1,
      claims: { tenant: 't' },
    },
    ...overrides,
  };
}

// Test-only peek at internals, so the public class stays free of test accessors.
function storedCount(store: MemoryRefreshTokenStore): number {
  return (store as unknown as { tokens: Map<string, unknown> }).tokens.size;
}
function tombstoneCount(store: MemoryRefreshTokenStore): number {
  return (store as unknown as { revokedFamilies: Map<string, number> }).revokedFamilies.size;
}
function storedEntries(store: MemoryRefreshTokenStore): Map<string, object> {
  return (store as unknown as { tokens: Map<string, object> }).tokens;
}
function familyCount(store: MemoryRefreshTokenStore): number {
  return (store as unknown as { families: Map<string, unknown> }).families.size;
}
function pruneRuns(store: MemoryRefreshTokenStore | MemoryTokenRevocationStore): number {
  return (store as unknown as { pruneRuns: number }).pruneRuns;
}

const GRACE_MS = 5 * 60_000;
const PRUNE_MS = 60_000;

describe('MemoryRefreshTokenStore', () => {
  it('consume returns ok once, then reused with the familyId', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    const first = await store.consume('h1', 1000);
    expect(first).toEqual({ status: 'ok', record: record() });
    expect(await store.consume('h1', 1001)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
  });

  it('find answers what consume would and changes nothing, not even the last use', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    await store.save(record({ tokenHash: 'used' }));
    await store.consume('used', 1000);
    const snapshot = () => structuredClone([[...storedEntries(store)], pruneRuns(store)]);
    const before = snapshot();
    const ok = await store.find('h1', 9000);
    expect(ok).toEqual({ status: 'ok', record: record() });
    expect(await store.find('used', 9000)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, 10_000, 90_000_000]) {
      expect(await store.find('h1', now)).toEqual({ status: 'invalid' });
    }
    expect(await store.find('nope', 9000)).toEqual({ status: 'invalid' });
    // A copy: changing it does not reach the store.
    if (ok.status === 'ok') ok.record.session.clientId = 'evil';
    expect(snapshot()).toEqual(before);
    await store.revokeFamily('f1');
    expect(await store.find('h1', 9000)).toEqual({ status: 'invalid' });
  });

  it('concurrent consume of one hash: exactly one ok, the rest reused', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    const results = await Promise.all(Array.from({ length: 5 }, () => store.consume('h1', 1000)));
    expect(results.filter(r => r.status === 'ok')).toHaveLength(1);
    expect(results.filter(r => r.status === 'reused')).toHaveLength(4);
  });

  it('consume of an unknown hash is invalid', async () => {
    const store = new MemoryRefreshTokenStore();
    expect(await store.consume('nope', 1000)).toEqual({ status: 'invalid' });
  });

  it('consume at or after expiresAt is invalid', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a' }));
    await store.save(record({ tokenHash: 'b' }));
    expect(await store.consume('a', 10_000)).toEqual({ status: 'invalid' });
    expect(await store.consume('b', 10_001)).toEqual({ status: 'invalid' });
  });

  it('stores and returns copies so a caller mutation cannot change the store', async () => {
    const store = new MemoryRefreshTokenStore();
    const saved = record();
    await store.save(saved);
    saved.session.claims.tenant = 'mutated-after-save';
    const result = await store.consume('h1', 1000);
    expect(result).toEqual({ status: 'ok', record: record() });
    if (result.status === 'ok') result.record.session.claims.tenant = 'mutated-after-consume';
    // a second consume reports reuse; the stored claims were never the caller's object
    expect(await store.consume('h1', 1001)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
  });

  it('keeps familyExpiresAt as stored', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ familyExpiresAt: 99_999 }));
    const result = await store.consume('h1', 1000);
    expect(result).toMatchObject({ status: 'ok', record: { familyExpiresAt: 99_999 } });
  });

  it('revokeFamily makes every token of the family invalid, including consumed ones', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a' }));
    await store.save(record({ tokenHash: 'b' }));
    await store.consume('a', 1000);
    await store.revokeFamily('f1');
    expect(await store.consume('a', 1001)).toEqual({ status: 'invalid' });
    expect(await store.consume('b', 1001)).toEqual({ status: 'invalid' });
  });

  it('revokeFamily leaves other families alone', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', familyId: 'f1' }));
    await store.save(record({ tokenHash: 'b', familyId: 'f2' }));
    await store.revokeFamily('f1');
    expect((await store.consume('b', 1000)).status).toBe('ok');
  });

  it('save into a revoked family yields a token that consumes as invalid', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a' }));
    await store.revokeFamily('f1');
    await store.save(record({ tokenHash: 'late' }));
    expect(await store.consume('late', 1000)).toEqual({ status: 'invalid' });
  });

  it('a successor saved after revokeFamily stays invalid past the earlier records expiry', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 5000 }));
    await store.revokeFamily('f1');
    await store.save(record({ tokenHash: 'succ', expiresAt: 50_000 }));
    expect(await store.consume('succ', 6000)).toEqual({ status: 'invalid' });
    expect(await store.consume('succ', 7000)).toEqual({ status: 'invalid' });
  });

  it('revoking a family with no records still kills a successor saved later', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.revokeFamily('f1');
    await store.consume('x', 100); // prune pass must not drop the pending tombstone
    await store.save(record({ tokenHash: 'succ', expiresAt: 50_000 }));
    expect(await store.consume('succ', 6000)).toEqual({ status: 'invalid' });
  });

  it('logout racing a refresh near expiry: the late successor stays invalid after a prune', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'pred', expiresAt: 5000 }));
    expect((await store.consume('pred', 4999)).status).toBe('ok');
    await store.revokeFamily('f1');
    await store.consume('other', 4999 + PRUNE_MS); // prune pass past pred.expiresAt
    await store.save(record({ tokenHash: 'succ', expiresAt: 500_000 }));
    expect(await store.consume('succ', 4999 + PRUNE_MS + 1)).toEqual({ status: 'invalid' });
  });

  it('logout tombstone is pruned once the in-flight grace and every known expiry have passed', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 10_000 }));
    expect((await store.consume('a', 1000)).status).toBe('ok'); // revokeSession consumes,
    await store.revokeFamily('f1'); // then revokes
    await store.consume('x', 1000 + GRACE_MS - 1);
    expect(tombstoneCount(store)).toBe(1);
    await store.consume('x', 1000 + GRACE_MS - 1 + PRUNE_MS); // next prune pass
    expect(tombstoneCount(store)).toBe(0);
  });

  it('reuse without a successor: the tombstone is bounded by the reuse time plus the grace', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 10_000 }));
    await store.consume('a', 1000);
    expect(await store.consume('a', 2000)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
    await store.revokeFamily('f1');
    await store.consume('x', 2000 + GRACE_MS - 1);
    expect(tombstoneCount(store)).toBe(1);
    await store.consume('x', 2000 + GRACE_MS - 1 + PRUNE_MS); // next prune pass
    expect(tombstoneCount(store)).toBe(0);
  });

  it('a successor saved a minute after the consume into a revoked family stays dead', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'pred', expiresAt: 10_000 }));
    await store.consume('pred', 1000);
    await store.revokeFamily('f1');
    await store.consume('x', 61_000); // prune pass a minute later
    await store.save(record({ tokenHash: 'succ', expiresAt: 1_000_000 }));
    expect(await store.consume('succ', 61_001)).toEqual({ status: 'invalid' });
    // the late save extended the tombstone past the successor's own expiry
    expect(await store.consume('succ', 1000 + GRACE_MS + 1)).toEqual({ status: 'invalid' });
    expect(tombstoneCount(store)).toBe(1);
  });

  it('a family revoked with no known consume stays pending through prunes', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.revokeFamily('f1');
    await store.consume('x', Number.MAX_SAFE_INTEGER);
    expect(tombstoneCount(store)).toBe(1);
  });

  it.each([
    ['revokeFamily', (store: MemoryRefreshTokenStore) => store.revokeFamily('f1')],
    ['revokeSubject', (store: MemoryRefreshTokenStore) => store.revokeSubject('u1')],
  ])('%s of a family that only expired leaves no tombstone for ever', async (_, revoke) => {
    const store = new MemoryRefreshTokenStore();
    await store.consume('x', 1000); // the next prune is not due before 1000 + PRUNE_MS
    await store.save(record({ tokenHash: 'a', expiresAt: 5000, familyExpiresAt: 200_000 }));
    await store.consume('x', 6000); // 'a' expired without being used, and is still stored
    expect(storedCount(store)).toBe(1);
    await revoke(store);
    await store.consume('x', 199_999); // the tombstone covers the deadline of the family,
    expect(tombstoneCount(store)).toBe(1);
    await store.consume('x', 199_999 + PRUNE_MS); // and goes with the next prune after it
    expect(tombstoneCount(store)).toBe(0);
    expect(storedCount(store)).toBe(0);
  });

  it('revokes many sessions of a subject in one pass over the store', async () => {
    const store = new MemoryRefreshTokenStore();
    const n = 50;
    for (let i = 0; i < n; i += 1) {
      await store.save(record({ tokenHash: `h${i}`, familyId: `f${i}` }));
    }
    const scans = vi.spyOn(storedEntries(store), 'values');
    await store.revokeSubject('u1');
    expect(tombstoneCount(store)).toBe(n);
    expect(scans.mock.calls.length).toBeLessThanOrEqual(1);
    scans.mockClear();
    await store.revokeFamily('f1');
    expect(scans).not.toHaveBeenCalled();
  });

  it('forgets a family with its last token', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a' }));
    await store.save(record({ tokenHash: 'b', familyId: 'f2', expiresAt: 900_000 }));
    expect(familyCount(store)).toBe(2);
    await store.consume('x', 10_000);
    expect(storedCount(store)).toBe(1);
    expect(familyCount(store)).toBe(1);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, undefined])(
    'save rejects expiresAt %s, which would never expire',
    async expiresAt => {
      const store = new MemoryRefreshTokenStore();
      const bad = record({ expiresAt: expiresAt as number });
      await expect(store.save(bad)).rejects.toThrow(
        new Error('expiresAt must be a finite number'),
      );
      expect(storedCount(store)).toBe(0);
    },
  );

  it('re-saving an existing hash keeps its consumed state', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    await store.consume('h1', 1000);
    await store.save(record());
    expect(await store.consume('h1', 1001)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
  });

  it('revokeSubject revokes that subject families only; a later save for the subject works', async () => {
    const store = new MemoryRefreshTokenStore();
    const other = { ...record().session, subject: 'u2' };
    await store.save(record({ tokenHash: 'a', familyId: 'f1' }));
    await store.save(record({ tokenHash: 'b', familyId: 'f2', session: other }));
    await store.revokeSubject('u1');
    expect(await store.consume('a', 1000)).toEqual({ status: 'invalid' });
    expect((await store.consume('b', 1000)).status).toBe('ok');
    await store.save(record({ tokenHash: 'c', familyId: 'f3' }));
    expect((await store.consume('c', 1000)).status).toBe('ok');
  });

  it('consumed record keeps no session data', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    expect(await store.consume('h1', 1000)).toEqual({ status: 'ok', record: record() });
    const entry = storedEntries(store).get('h1');
    expect(entry).not.toHaveProperty('session');
    expect(entry).not.toHaveProperty('tokenHash');
    expect(entry).toEqual({
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
      expiresAt: 10_000,
      consumedAt: 1000,
    });
  });

  it('a consumed marker still detects reuse and revokeSubject', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    expect((await store.consume('h1', 1000)).status).toBe('ok');
    expect(await store.consume('h1', 1001)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
    await store.revokeSubject('u1');
    await store.save(record({ tokenHash: 'succ', expiresAt: 50_000 }));
    expect(await store.consume('succ', 1002)).toEqual({ status: 'invalid' });
  });

  it('revokeSubject catches an in-flight successor whose predecessor just expired', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'A', expiresAt: 5000 }));
    expect((await store.consume('A', 4999)).status).toBe('ok');
    const runs = pruneRuns(store);
    await store.consume('other', 4999 + PRUNE_MS + 1000); // a prune pass past A.expiresAt
    expect(pruneRuns(store)).toBe(runs + 1);
    await store.revokeSubject('u1');
    await store.save(record({ tokenHash: 'B', expiresAt: 10_000_000 }));
    expect(await store.consume('B', 4999 + PRUNE_MS + 1001)).toEqual({ status: 'invalid' });
  });

  it('prune runs at most once per interval', async () => {
    const store = new MemoryRefreshTokenStore();
    for (let i = 0; i < 1000; i += 1) await store.consume(randomUUID(), 1000 + i * 59);
    expect(pruneRuns(store)).toBe(1);
    await store.consume(randomUUID(), 1000 + PRUNE_MS);
    expect(pruneRuns(store)).toBe(2);
  });

  it('a backward clock step does not stall pruning', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.consume(randomUUID(), 10_000_000); // clock ran ahead, then is stepped back
    await store.save(record({ expiresAt: 2_000 }));
    await store.consume(randomUUID(), 3_000);
    expect(pruneRuns(store)).toBe(2);
    expect(storedCount(store)).toBe(0);
  });

  it('an expired, unpruned live record does not suppress the in-flight grace on revoke', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 5_000 }));
    await store.save(record({ tokenHash: 'stale', expiresAt: 2_500 }));
    await store.consume('a', 2_000); // prunes; successor of 'a' now in flight
    await store.consume(randomUUID(), 3_000); // 'stale' expired, next prune not due yet
    await store.revokeFamily('f1');
    await store.consume(randomUUID(), 2_000 + GRACE_MS - 1); // prune before the grace ends
    await store.save(record({ tokenHash: 'late', expiresAt: 2_000 + GRACE_MS + 10_000 }));
    expect(await store.consume('late', 2_000 + GRACE_MS)).toEqual({ status: 'invalid' });
  });

  it('expired markers are dropped after max(expiresAt, consumedAt + grace)', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 5000 }));
    expect((await store.consume('a', 4000)).status).toBe('ok');
    await store.consume('x', 4000 + GRACE_MS - 1);
    expect(pruneRuns(store)).toBe(2);
    expect(storedEntries(store).has('a')).toBe(true);
    await store.consume('x', 4000 + GRACE_MS - 1 + PRUNE_MS);
    expect(pruneRuns(store)).toBe(3);
    expect(storedEntries(store).has('a')).toBe(false);
  });

  it('a marker is kept until its own expiresAt when that is beyond the grace', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 10 * 60_000 }));
    expect((await store.consume('a', 1000)).status).toBe('ok');
    const runs = pruneRuns(store);
    await store.consume(randomUUID(), 1000 + GRACE_MS + PRUNE_MS);
    expect(pruneRuns(store)).toBe(runs + 1);
    expect(await store.consume('a', 1000 + GRACE_MS + PRUNE_MS + 1)).toEqual({
      status: 'reused',
      familyId: 'f1',
      subject: 'u1',
      clientId: 'app-1',
    });
  });

  it('a marker is dropped by a prune exactly at max(expiresAt, consumedAt + grace)', async () => {
    const boundary = 4000 + GRACE_MS;
    const kept = new MemoryRefreshTokenStore();
    await kept.save(record({ tokenHash: 'a', expiresAt: 5000 }));
    expect((await kept.consume('a', 4000)).status).toBe('ok');
    await kept.consume('x', boundary - 1);
    expect(pruneRuns(kept)).toBe(2);
    expect(storedEntries(kept).has('a')).toBe(true);

    const dropped = new MemoryRefreshTokenStore();
    await dropped.save(record({ tokenHash: 'a', expiresAt: 5000 }));
    expect((await dropped.consume('a', 4000)).status).toBe('ok');
    await dropped.consume('x', boundary);
    expect(pruneRuns(dropped)).toBe(2);
    expect(storedEntries(dropped).has('a')).toBe(false);
  });

  it('a used token stays reused past its own expiry while its family has a live token', async () => {
    const store = new MemoryRefreshTokenStore();
    const day = 24 * 60 * PRUNE_MS;
    await store.save(record({ tokenHash: 'used', expiresAt: 5000 }));
    await store.consume('used', 1000);
    await store.save(record({ tokenHash: 'live', expiresAt: day }));
    await store.consume('x', day - 2); // a prune pass long after the used token expired
    const reused = { status: 'reused', familyId: 'f1', subject: 'u1', clientId: 'app-1' };
    expect(await store.find('used', day - 1)).toEqual(reused);
    expect(await store.consume('used', day - 1)).toEqual(reused);
  });

  it('the successor of an expired token keeps the whole chain of used ones', async () => {
    const store = new MemoryRefreshTokenStore();
    const ttl = 10 * 60_000;
    await store.save(record({ tokenHash: 't0', expiresAt: ttl }));
    for (let i = 1; i <= 100; i += 1) {
      const now = i * (ttl - 1);
      expect((await store.consume(`t${i - 1}`, now - i + 1)).status).toBe('ok');
      await store.save(record({ tokenHash: `t${i}`, expiresAt: now - i + 1 + ttl }));
    }
    expect(storedCount(store)).toBe(101);
    const withSession = [...storedEntries(store)].filter(([, e]) => 'session' in e).map(([h]) => h);
    expect(withSession).toEqual(['t100']); // only the live tail carries session data
    expect(await store.consume('t0', 100 * ttl)).toMatchObject({ status: 'reused' });
  });

  it('a family is dropped as a whole once its last token has expired', async () => {
    const store = new MemoryRefreshTokenStore();
    const last = 10 * 60_000;
    await store.save(record({ tokenHash: 'a', expiresAt: 5000 }));
    await store.consume('a', 1000);
    await store.save(record({ tokenHash: 'b', expiresAt: last }));
    await store.save(record({ tokenHash: 'other', familyId: 'f2', expiresAt: 10 * last }));
    await store.consume('x', last - 1);
    expect(storedCount(store)).toBe(3);
    await store.consume('x', last - 1 + PRUNE_MS);
    expect([...storedEntries(store).keys()]).toEqual(['other']);
  });

  it('a used token of a revoked family never turns back into reused', async () => {
    const store = new MemoryRefreshTokenStore();
    // The used token is kept for the in-flight grace, which ends after everything has expired.
    await store.save(record({ tokenHash: 'used', expiresAt: 5000 }));
    await store.consume('used', 1000);
    await store.save(record({ tokenHash: 'live', expiresAt: 6000 }));
    await store.revokeFamily('f1');
    await store.consume('x', 1000 + PRUNE_MS); // a prune pass past both expiries
    expect(await store.consume('used', 1001 + PRUNE_MS)).toEqual({ status: 'invalid' });
    await store.consume('x', 1000 + GRACE_MS + PRUNE_MS);
    expect(storedCount(store)).toBe(0);
    expect(tombstoneCount(store)).toBe(0);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])(
    'consume with a non-finite now (%s) is invalid, burns nothing and skips the prune',
    async bad => {
      const store = new MemoryRefreshTokenStore();
      await store.save(record());
      expect(await store.consume('h1', bad)).toEqual({ status: 'invalid' });
      expect(pruneRuns(store)).toBe(0);
      expect(storedCount(store)).toBe(1);
      // The token was not consumed, and pruning still runs on schedule afterwards.
      expect(await store.consume('h1', 1000)).toEqual({ status: 'ok', record: record() });
      expect(pruneRuns(store)).toBe(1);
      await store.consume('other', 1000 + PRUNE_MS - 1);
      expect(pruneRuns(store)).toBe(1);
      await store.consume('other', 1000 + PRUNE_MS);
      expect(pruneRuns(store)).toBe(2);
    },
  );

  it('a non-finite now does not drop tombstones or markers', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record());
    await store.consume('h1', 1000);
    await store.revokeFamily('f1');
    await store.consume('x', Number.POSITIVE_INFINITY);
    expect(storedCount(store)).toBe(1);
    expect(tombstoneCount(store)).toBe(1);
  });

  it('expired records are dropped', async () => {
    const store = new MemoryRefreshTokenStore();
    await store.save(record({ tokenHash: 'a', expiresAt: 5000 }));
    await store.save(record({ tokenHash: 'b', expiresAt: 5000 }));
    expect(storedCount(store)).toBe(2);
    await store.consume('a', 6000);
    expect(storedCount(store)).toBe(0);
  });
});

describe('MemoryTokenRevocationStore', () => {
  it('isRevoked is false until revoke, true after', async () => {
    const store = new MemoryTokenRevocationStore();
    expect(await store.isRevoked('j1', 1000)).toBe(false);
    await store.revoke('j1', 5000);
    expect(await store.isRevoked('j1', 1000)).toBe(true);
    expect(await store.isRevoked('j2', 1000)).toBe(false);
  });

  it('an entry is forgotten at expiresAt', async () => {
    const store = new MemoryTokenRevocationStore();
    await store.revoke('j1', 5000);
    expect(await store.isRevoked('j1', 4999)).toBe(true);
    expect(await store.isRevoked('j1', 5000)).toBe(false);
  });

  it('prunes expired entries when revoking', async () => {
    const store = new MemoryTokenRevocationStore();
    await store.revoke('old', 100);
    await store.revoke('new', 9000);
    // prune is lazy; only observable behaviourally
    expect(await store.isRevoked('old', 200)).toBe(false);
    expect(await store.isRevoked('new', 200)).toBe(true);
  });
  it('MemoryTokenRevocationStore: a backward clock step does not stall pruning', async () => {
    const store = new MemoryTokenRevocationStore();
    await store.isRevoked('x', 10_000_000);
    await store.revoke('j1', 2_000);
    await store.isRevoked('x', 3_000);
    expect(pruneRuns(store)).toBe(2);
  });

  it('MemoryTokenRevocationStore prunes at most once per interval', async () => {
    const store = new MemoryTokenRevocationStore();
    await store.revoke('j1', 5000);
    for (let i = 0; i < 1000; i += 1) await store.isRevoked(randomUUID(), 1000 + i * 59);
    expect(pruneRuns(store)).toBe(1);
    // expired before any prune ran past it: still reported as not revoked
    expect(await store.isRevoked('j1', 5000)).toBe(false);
    expect(pruneRuns(store)).toBe(1);
    await store.isRevoked(randomUUID(), 1000 + PRUNE_MS);
    expect(pruneRuns(store)).toBe(2);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY])(
    'isRevoked with a non-finite now (%s) fails closed for a revoked jti and skips the prune',
    async bad => {
      const store = new MemoryTokenRevocationStore();
      await store.revoke('j1', 100_000);
      expect(await store.isRevoked('j1', bad)).toBe(true);
      expect(await store.isRevoked('j2', bad)).toBe(false);
      expect(pruneRuns(store)).toBe(0);
      // Pruning is not frozen: it runs on schedule with finite times.
      await store.isRevoked('j2', 1000);
      expect(pruneRuns(store)).toBe(1);
      await store.isRevoked('j2', 1000 + PRUNE_MS);
      expect(pruneRuns(store)).toBe(2);
      expect(await store.isRevoked('j1', 99_999)).toBe(true);
    },
  );

  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])(
    'revoke with a non-finite expiresAt (%s) throws a plain Error and stores nothing',
    async bad => {
      const store = new MemoryTokenRevocationStore();
      await expect(store.revoke('j1', bad)).rejects.toThrow(
        new Error('expiresAt must be a finite number'),
      );
      expect(await store.isRevoked('j1', 1000)).toBe(false);
      // An existing entry is left as it was.
      await store.revoke('j2', 5000);
      await expect(store.revoke('j2', bad)).rejects.toThrow(Error);
      expect(await store.isRevoked('j2', 4999)).toBe(true);
      expect(await store.isRevoked('j2', 5000)).toBe(false);
    },
  );
});
