import { describe, it, expect, vi } from 'vitest';
import { JwksKeyResolver, type JwksKey } from './jwks-key-resolver';

const b64url = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
const token = (header: object) => `${b64url(header)}.${b64url({ sub: 'u1' })}.sig`;

function setup(keys: JwksKey[] = [{ kid: 'k1', publicKey: 'PEM-1' }]) {
  let now = 0;
  const fetchKeys = vi.fn(() => Promise.resolve(keys));
  const resolver = new JwksKeyResolver(fetchKeys, { now: () => now });
  return { resolver, fetchKeys, advance: (ms: number) => (now += ms) };
}

describe('JwksKeyResolver', () => {
  it('resolves the key matching the kid', async () => {
    const { resolver } = setup();
    await expect(resolver.resolve(token({ alg: 'RS256', kid: 'k1' }))).resolves.toBe('PEM-1');
  });

  it('fetches once for a flood of unknown kids within the cooldown', async () => {
    const { resolver, fetchKeys } = setup();
    const attempts = Array.from({ length: 50 }, (_, i) =>
      resolver.resolve(token({ alg: 'RS256', kid: `random-${i}` })).catch(() => 'rejected'),
    );
    expect(await Promise.all(attempts)).toEqual(Array(50).fill('rejected'));
    expect(fetchKeys).toHaveBeenCalledTimes(1);
    await expect(resolver.resolve(token({ alg: 'RS256', kid: 'k1' }))).resolves.toBe('PEM-1');
    expect(fetchKeys).toHaveBeenCalledTimes(1);
  });

  it('refetches for an unknown kid after the cooldown', async () => {
    const { resolver, fetchKeys, advance } = setup();
    await resolver.resolve(token({ alg: 'RS256', kid: 'k1' }));
    advance(30_000);
    await expect(resolver.resolve(token({ alg: 'RS256', kid: 'k2' }))).rejects.toThrow();
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  it('refreshes the key set after max age', async () => {
    const { resolver, fetchKeys, advance } = setup();
    await resolver.resolve(token({ alg: 'RS256', kid: 'k1' }));
    advance(10 * 60_000);
    await resolver.resolve(token({ alg: 'RS256', kid: 'k1' }));
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  it.each([
    ['non-RS256 alg', token({ alg: 'HS256', kid: 'k1' })],
    ['alg none', token({ alg: 'none', kid: 'k1' })],
    ['malformed header', 'not-a-jwt'],
    ['non-JSON header', 'bm90LWpzb24.e30.sig'],
    ['non-string kid', token({ alg: 'RS256', kid: 42 })],
  ])('rejects %s without fetching', async (_, raw) => {
    const { resolver, fetchKeys } = setup();
    await expect(resolver.resolve(raw)).rejects.toThrow();
    expect(fetchKeys).not.toHaveBeenCalled();
  });

  it('accepts a token without kid only when the set has exactly one key', async () => {
    await expect(setup().resolver.resolve(token({ alg: 'RS256' }))).resolves.toBe('PEM-1');
    const two = setup([
      { kid: 'k1', publicKey: 'PEM-1' },
      { kid: 'k2', publicKey: 'PEM-2' },
    ]);
    await expect(two.resolver.resolve(token({ alg: 'RS256' }))).rejects.toThrow(/kid/);
  });

  it('recovers after a fetch failure once the cooldown passes', async () => {
    let now = 0;
    const fetchKeys = vi
      .fn<() => Promise<JwksKey[]>>()
      .mockRejectedValueOnce(new Error('ECONNREFUSED'))
      .mockResolvedValue([{ kid: 'k1', publicKey: 'PEM-1' }]);
    const resolver = new JwksKeyResolver(fetchKeys, { now: () => now });
    const raw = token({ alg: 'RS256', kid: 'k1' });

    await expect(resolver.resolve(raw)).rejects.toThrow();
    await expect(resolver.resolve(raw)).rejects.toThrow();
    expect(fetchKeys).toHaveBeenCalledTimes(1);

    now += 30_000;
    await expect(resolver.resolve(raw)).resolves.toBe('PEM-1');
  });

  it('shares one in-flight fetch between concurrent requests', async () => {
    const { resolver, fetchKeys } = setup();
    const raw = token({ alg: 'RS256', kid: 'k1' });
    await Promise.all([resolver.resolve(raw), resolver.resolve(raw), resolver.resolve(raw)]);
    expect(fetchKeys).toHaveBeenCalledTimes(1);
  });

  it('serves cached keys without waiting while a stale set refreshes', async () => {
    const { resolver, fetchKeys, advance } = setup();
    await resolver.resolve(token({ alg: 'RS256', kid: 'k1' }));
    fetchKeys.mockImplementationOnce(() => new Promise<JwksKey[]>(() => {})); // JWKS host hangs
    advance(10 * 60_000);
    await expect(resolver.resolve(token({ alg: 'RS256', kid: 'k1' }))).resolves.toBe('PEM-1');
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  it('keeps stale keys after a failed refresh and reports the failure', async () => {
    let now = 0;
    const onRefreshError = vi.fn();
    const fetchKeys = vi.fn(() => Promise.resolve<JwksKey[]>([{ kid: 'k1', publicKey: 'PEM-1' }]));
    const resolver = new JwksKeyResolver(fetchKeys, { now: () => now, onRefreshError });
    await resolver.resolve(token({ alg: 'RS256', kid: 'k1' }));
    fetchKeys.mockRejectedValueOnce(new Error('down'));
    now += 10 * 60_000;
    await expect(resolver.resolve(token({ alg: 'RS256', kid: 'k1' }))).resolves.toBe('PEM-1');
    await vi.waitFor(() =>
      expect(onRefreshError).toHaveBeenCalledWith(expect.objectContaining({ message: 'down' })),
    );
    await expect(resolver.resolve(token({ alg: 'RS256', kid: 'k1' }))).resolves.toBe('PEM-1');
  });
});
