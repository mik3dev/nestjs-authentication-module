import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ed25519Pem, mlDsaPem, rsaPem, rsaPublicJwk } from './__fixtures__/keys';
import { mlDsaSupported } from './ml-dsa';
import type { SigningAlgorithm } from './algorithms';
import { importKey } from './keys';
import { signJwt, verifyJwt } from './jwt';
import { KeyError, KeysUnavailableError, TokenError } from './errors';
import { RemoteJwks, type RemoteJwksOptions } from './remote-jwks';

type PublicJwkJson = Record<string, unknown>;

async function publishedJwk(pair = ed25519Pem(), kid = 'k1'): Promise<PublicJwkJson> {
  const key = await importKey({ publicKey: pair.publicKey });
  return { ...key.publicJwk, kid };
}

const jsonResponse = (body: unknown, init?: ResponseInit) =>
  new Response(typeof body === 'string' ? body : JSON.stringify(body), init);

function streamResponse(chunks: Uint8Array[], init?: ResponseInit): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
  return new Response(stream, init);
}

async function setup(jwks: unknown[] | undefined = undefined, options: RemoteJwksOptions = {}) {
  const keys = jwks ?? [await publishedJwk()];
  let now = 0;
  const fetch = vi.fn<typeof globalThis.fetch>(() => Promise.resolve(jsonResponse({ keys })));
  const remote = new RemoteJwks('https://issuer.example/.well-known/jwks.json', {
    now: () => now,
    fetch,
    ...options,
  });
  return { remote, fetch, advance: (ms: number) => (now += ms) };
}

const header = (kid: string | undefined, alg = 'Ed25519') => ({ alg, kid }) as never;

describe('RemoteJwks', () => {
  it('resolves the key matching the kid', async () => {
    const { remote } = await setup();
    await expect(remote.resolver(header('k1'))).resolves.toMatchObject({ type: 'public' });
  });

  it('requests with timeout signal, redirect refusal and a JSON accept header', async () => {
    const { remote, fetch } = await setup();
    await remote.resolver(header('k1'));
    expect(fetch).toHaveBeenCalledWith('https://issuer.example/.well-known/jwks.json', {
      signal: expect.any(AbortSignal),
      redirect: 'error',
      headers: { accept: 'application/json' },
    });
  });

  it('fetches once for a flood of unknown kids within the cooldown', async () => {
    const { remote, fetch } = await setup();
    const attempts = Array.from({ length: 50 }, (_, i) =>
      remote.resolver(header(`random-${i}`)).catch(() => 'rejected'),
    );
    expect(await Promise.all(attempts)).toEqual(Array(50).fill('rejected'));
    expect(fetch).toHaveBeenCalledTimes(1);
    await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('rejects an unknown kid with a TokenError', async () => {
    const { remote } = await setup();
    await expect(remote.resolver(header('nope'))).rejects.toBeInstanceOf(TokenError);
  });

  it('refetches for an unknown kid after the cooldown', async () => {
    const { remote, fetch, advance } = await setup();
    await remote.resolver(header('k1'));
    advance(30_000);
    await expect(remote.resolver(header('k2'))).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('refreshes the key set after max age', async () => {
    const { remote, fetch, advance } = await setup();
    await remote.resolver(header('k1'));
    advance(10 * 60_000);
    await remote.resolver(header('k1'));
    await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  });

  it.each([
    ['an alg outside the allow-list', header('k1', 'HS256')],
    ['alg none', header('k1', 'none')],
    ['a missing alg', { kid: 'k1' } as never],
    ['a missing kid', header(undefined)],
    ['an empty kid', header('')],
    ['a non-string kid', { alg: 'Ed25519', kid: 42 } as never],
  ])('rejects %s without fetching', async (_, h) => {
    const { remote, fetch } = await setup();
    await expect(remote.resolver(h)).rejects.toBeInstanceOf(TokenError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('rejects an alg outside the configured algorithms without fetching', async () => {
    const { remote, fetch } = await setup(undefined, { algorithms: ['ES256'] });
    await expect(remote.resolver(header('k1', 'Ed25519'))).rejects.toBeInstanceOf(TokenError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('rejects a header alg that differs from the alg the key was published for', async () => {
    const { remote } = await setup();
    await expect(remote.resolver(header('k1', 'ES256'))).rejects.toMatchObject({
      name: 'TokenError',
      cause: { name: 'AlgorithmMismatch' },
    });
  });

  it('recovers after a fetch failure once the cooldown passes', async () => {
    const jwk = await publishedJwk();
    let now = 0;
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockRejectedValueOnce(new Error('ECONNREFUSED'))
      .mockImplementation(() => Promise.resolve(jsonResponse({ keys: [jwk] })));
    const remote = new RemoteJwks('https://issuer.example/jwks', { now: () => now, fetch });

    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
    expect(fetch).toHaveBeenCalledTimes(1);

    now += 30_000;
    await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
  });

  it('shares one in-flight fetch between concurrent requests', async () => {
    const { remote, fetch } = await setup();
    await Promise.all([
      remote.resolver(header('k1')),
      remote.resolver(header('k1')),
      remote.resolver(header('k1')),
    ]);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('serves cached keys without waiting while a stale set refreshes', async () => {
    const { remote, fetch, advance } = await setup();
    await remote.resolver(header('k1'));
    fetch.mockImplementationOnce(() => new Promise<Response>(() => {})); // JWKS host hangs
    advance(10 * 60_000);
    await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('keeps stale keys after a failed refresh and reports the failure', async () => {
    const onRefreshError = vi.fn();
    const { remote, fetch, advance } = await setup(undefined, { onRefreshError });
    await remote.resolver(header('k1'));
    fetch.mockRejectedValueOnce(new Error('down'));
    advance(10 * 60_000);
    await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
    await vi.waitFor(() => expect(onRefreshError).toHaveBeenCalledTimes(1));
    await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
  });

  it('cold failure rejects with KeysUnavailableError, not a TokenError', async () => {
    const fetch = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('down SECRET'));
    const remote = new RemoteJwks('https://issuer.example/jwks', { fetch });
    const err = await remote.resolver(header('k1')).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeysUnavailableError);
    expect(err).not.toBeInstanceOf(TokenError);
    expect((err as Error).cause).toEqual({ name: 'JwksUnavailable' });
  });

  it('a header that no key could match is a TokenError during an outage, without a fetch', async () => {
    const fetch = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('down'));
    const remote = new RemoteJwks('https://issuer.example/jwks', { fetch });
    await expect(remote.resolver(header(undefined))).rejects.toBeInstanceOf(TokenError);
    await expect(remote.resolver(header('k1', 'HS256'))).rejects.toBeInstanceOf(TokenError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('an unknown kid stays a TokenError while cached keys are in use and refreshes fail', async () => {
    const { remote, fetch, advance } = await setup();
    await remote.resolver(header('k1'));
    fetch.mockRejectedValue(new Error('down'));
    advance(30_000);
    const err = await remote.resolver(header('other')).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TokenError);
    expect((err as TokenError).cause).toEqual({ name: 'UnknownKid' });
  });

  it('reports "JWKS unavailable" when nothing is cached', async () => {
    const fetch = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('down'));
    const remote = new RemoteJwks('https://issuer.example/jwks', { fetch });
    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
  });

  it('reports a cold-start failure to onRefreshError, at most once per cooldown', async () => {
    const onRefreshError = vi.fn();
    const fetch = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('down'));
    let now = 0;
    const remote = new RemoteJwks('https://user:pass@issuer.example/jwks', {
      fetch,
      onRefreshError,
      now: () => now,
    });
    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(onRefreshError).toHaveBeenCalledTimes(1);
    expect(JSON.stringify([onRefreshError.mock.calls[0][0].message])).not.toMatch(/pass|issuer/);
    now += 30_000;
    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
    expect(onRefreshError).toHaveBeenCalledTimes(2);
  });

  describe('maxStaleMs', () => {
    const HOUR = 3_600_000;

    it('serves stale keys until maxStaleMs, then fails closed', async () => {
      const { remote, fetch, advance } = await setup();
      await remote.resolver(header('k1')); // fetchedAt = 0
      fetch.mockRejectedValue(new Error('blocked'));
      advance(HOUR - 1);
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
      advance(1);
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
      // Still closed while the endpoint stays blocked, even for the formerly known kid.
      advance(60_000);
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });

    it('restores resolution once a refresh succeeds after expiry', async () => {
      const { remote, fetch, advance } = await setup();
      await remote.resolver(header('k1'));
      fetch.mockRejectedValueOnce(new Error('blocked'));
      advance(HOUR);
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
      advance(30_000);
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
    });

    it('resets the stale window on a successful refresh', async () => {
      const { remote, advance } = await setup();
      await remote.resolver(header('k1')); // fetchedAt = 0
      advance(10 * 60_000);
      await remote.resolver(header('k1')); // SWR refresh succeeds in the background
      await new Promise(resolve => setTimeout(resolve, 0)); // let the refresh settle
      advance(HOUR - 1); // past the first fetch's window, inside the second's
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
    });
  });

  it('an unknown kid is an outage when the set expires while the refresh fails', async () => {
    const { remote, fetch, advance } = await setup();
    await remote.resolver(header('k1')); // fetchedAt = 0
    advance(3_600_000 - 1);
    fetch.mockImplementationOnce(() => {
      advance(1); // the request takes the set past maxStaleMs
      return Promise.reject(new Error('blocked'));
    });
    const err = await remote.resolver(header('other')).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeysUnavailableError);
    expect((err as Error).cause).toEqual({ name: 'JwksUnavailable' });
  });

  describe('a clock that steps back', () => {
    const HOUR = 3_600_000;

    it('holds back the next fetch for one cooldown, not for the size of the step', async () => {
      const { remote, fetch, advance } = await setup();
      fetch.mockRejectedValueOnce(new Error('down'));
      await expect(remote.resolver(header('k1'))).rejects.toBeInstanceOf(KeysUnavailableError);
      advance(-HOUR);
      await expect(remote.resolver(header('k1'))).rejects.toBeInstanceOf(KeysUnavailableError);
      expect(fetch).toHaveBeenCalledTimes(1);
      advance(30_000);
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
      expect(fetch).toHaveBeenCalledTimes(2);
    });

    it('does not lift the cooldown, however often it steps', async () => {
      const { remote, fetch, advance } = await setup();
      for (let i = 0; i < 200; i += 1) {
        await expect(remote.resolver(header('other'))).rejects.toBeInstanceOf(TokenError);
        advance(-1);
      }
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('fetches at once when the clock returns and the set only looks too old', async () => {
      const { remote, fetch, advance } = await setup();
      await remote.resolver(header('k1'));
      advance(-2 * HOUR);
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
      advance(2 * HOUR + 6_000);
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
      expect(fetch).toHaveBeenCalledTimes(2);
    });

    it('does not keep a stale set alive for the size of the step', async () => {
      const { remote, fetch, advance } = await setup();
      await remote.resolver(header('k1'));
      fetch.mockRejectedValue(new Error('blocked'));
      advance(-24 * HOUR);
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
      advance(HOUR);
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });
  });

  describe('option validation', () => {
    const URL_OK = 'https://issuer.example/jwks';
    const build = (options: RemoteJwksOptions) => () => new RemoteJwks(URL_OK, options);

    it('rejects an unknown option instead of ignoring it', () => {
      const typo = { maxStale: 1000 } as RemoteJwksOptions;
      expect(build(typo)).toThrow(new KeyError('unknown option "maxStale"'));
    });

    it.each(['cooldownMs', 'maxAgeMs', 'maxStaleMs', 'timeoutMs', 'maxBytes'] as const)(
      'rejects NaN, Infinity, 0 and negative %s, naming only the option',
      name => {
        for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 0, -1]) {
          const attempt = build({ [name]: bad });
          expect(attempt).toThrow(KeyError);
          expect(attempt).toThrow(new RegExp(`^${name} must`));
          expect(attempt).not.toThrow(/NaN|Infinity|-1/);
        }
      },
    );

    it('rejects a timeoutMs that a timer cannot keep', () => {
      for (const timeoutMs of [2 ** 31, 2 ** 33, 2500.5]) {
        expect(build({ timeoutMs })).toThrow(
          new KeyError('timeoutMs must be an integer of at most 2147483647'),
        );
      }
      expect(build({ timeoutMs: 2 ** 31 - 1 })).not.toThrow();
    });

    it('rejects null as algorithms instead of allowing all of them', () => {
      expect(build({ algorithms: null as never })).toThrow(/^algorithms must be/);
    });

    it('rejects maxStaleMs below maxAgeMs', () => {
      expect(build({ maxAgeMs: 10_000, maxStaleMs: 9_999 })).toThrow(KeyError);
      expect(build({ maxAgeMs: 10_000, maxStaleMs: 10_000 })).not.toThrow();
      // The default maxAgeMs (10 min) also bounds a lone maxStaleMs.
      expect(build({ maxStaleMs: 1_000 })).toThrow('maxStaleMs must be >= maxAgeMs');
    });

    it('rejects empty or unknown algorithms', () => {
      expect(build({ algorithms: [] })).toThrow(KeyError);
      expect(build({ algorithms: ['HS256' as never] })).toThrow(KeyError);
      expect(build({ algorithms: ['ES256', 'none' as never] })).toThrow(KeyError);
      expect(build({ algorithms: 'ES256' as never })).toThrow(KeyError);
      expect(build({ algorithms: Object.assign([], { 1: 'ES256' }) as never })).toThrow(KeyError);
    });

    it('keeps the algorithms it validated when the caller changes the list', async () => {
      const algorithms: SigningAlgorithm[] = ['ES256'];
      const { remote, fetch } = await setup(undefined, { algorithms });
      algorithms.push('Ed25519');
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'AlgorithmNotAllowed' },
      });
      expect(fetch).not.toHaveBeenCalled();
    });

    // A list of algorithms passed as the options would otherwise leave the whole allow-list on.
    it.each([[['Ed25519']], ['Ed25519'], [null]])('rejects options of %j', options => {
      expect(build(options as never)).toThrow(new KeyError('options must be an object'));
    });

    it('rejects an http: url unless allowInsecureUrl', () => {
      const url = 'http://issuer.example/jwks';
      expect(() => new RemoteJwks(url)).toThrow(KeyError);
      expect(() => new RemoteJwks(url)).toThrow(/url/);
      expect(() => new RemoteJwks(url, { allowInsecureUrl: false })).toThrow(KeyError);
      expect(() => new RemoteJwks(url, { allowInsecureUrl: true })).not.toThrow();
      expect(() => new RemoteJwks('https://issuer.example/jwks')).not.toThrow();
    });

    it('rejects data: and file: urls even with allowInsecureUrl', () => {
      for (const url of [
        'data:application/json,{"keys":[]}',
        'file:///etc/jwks.json',
        'ftp://issuer.example/jwks',
      ]) {
        expect(() => new RemoteJwks(url, { allowInsecureUrl: true })).toThrow(KeyError);
        expect(() => new RemoteJwks(url, { allowInsecureUrl: true })).toThrow(/url/);
      }
    });

    it('rejects an invalid url without echoing it', () => {
      const attempt = () => new RemoteJwks('not a url with SECRET', {});
      expect(attempt).toThrow(KeyError);
      expect(attempt).not.toThrow(/SECRET/);
    });
  });

  it('fails closed when a refresh started before the deadline settles after it', async () => {
    const HOUR = 3_600_000;
    const { remote, fetch, advance } = await setup();
    await remote.resolver(header('k1')); // fetchedAt = 0
    let failLate!: (error: Error) => void;
    fetch.mockImplementationOnce(
      () =>
        new Promise<Response>((_, reject) => {
          failLate = reject;
        }),
    );
    advance(HOUR - 1);
    await expect(remote.resolver(header('k1'))).resolves.toBeDefined(); // starts the refresh
    advance(1);
    failLate(new Error('blocked'));
    await new Promise(resolve => setTimeout(resolve, 0));
    await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
      cause: { name: 'JwksUnavailable' },
    });
  });

  describe('hostile endpoint', () => {
    it('aborts a fetch slower than timeoutMs', async () => {
      const fetch = vi.fn<typeof globalThis.fetch>(
        (_url, init) =>
          new Promise<Response>((_, reject) => {
            init?.signal?.addEventListener('abort', () => reject(init.signal?.reason));
          }),
      );
      const remote = new RemoteJwks('https://issuer.example/jwks', { fetch, timeoutMs: 20 });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });

    it('aborts a body that stalls after the headers', async () => {
      const fetch = vi.fn<typeof globalThis.fetch>((_url, init) => {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            init?.signal?.addEventListener('abort', () => controller.error(init.signal?.reason));
          },
        });
        return Promise.resolve(new Response(stream));
      });
      const remote = new RemoteJwks('https://issuer.example/jwks', { fetch, timeoutMs: 20 });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });

    it('rejects a body larger than maxBytes by counting streamed bytes', async () => {
      const chunk = new Uint8Array(40).fill(0x20);
      // No content-length header: only the streamed count can catch this.
      const fetch = vi.fn<typeof globalThis.fetch>(() =>
        Promise.resolve(streamResponse([chunk, chunk, chunk])),
      );
      const onRefreshError = vi.fn();
      const remote = new RemoteJwks('https://issuer.example/jwks', {
        fetch,
        maxBytes: 100,
        onRefreshError,
      });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
      expect(onRefreshError).toHaveBeenCalledWith(
        expect.objectContaining({ message: 'JWKS response exceeds the size limit' }),
      );
    });

    it('accepts a body exactly at maxBytes', async () => {
      const jwk = await publishedJwk();
      const body = JSON.stringify({ keys: [jwk] });
      const fetch = vi.fn<typeof globalThis.fetch>(() => Promise.resolve(new Response(body)));
      const remote = new RemoteJwks('https://issuer.example/jwks', {
        fetch,
        maxBytes: Buffer.byteLength(body),
      });
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
    });

    it.each([
      ['non-JSON', 'this is not json'],
      ['a missing keys array', '{"keys":"nope"}'],
      ['a JSON array', '[]'],
      ['JSON null', 'null'],
    ])('rejects %s', async (_, body) => {
      const fetch = vi.fn<typeof globalThis.fetch>(() => Promise.resolve(new Response(body)));
      const remote = new RemoteJwks('https://issuer.example/jwks', { fetch });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });

    it('treats a non-2xx response as a failure', async () => {
      const fetch = vi.fn<typeof globalThis.fetch>(() =>
        Promise.resolve(new Response('{"keys":[]}', { status: 503 })),
      );
      const onRefreshError = vi.fn();
      const remote = new RemoteJwks('https://issuer.example/jwks', { fetch, onRefreshError });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
      expect(onRefreshError).toHaveBeenCalledWith(
        expect.objectContaining({ message: 'JWKS request returned HTTP 503' }),
      );
    });

    it('treats a bodiless response as a failure', async () => {
      const fetch = vi.fn<typeof globalThis.fetch>(() =>
        Promise.resolve(new Response(null, { status: 200 })),
      );
      const remote = new RemoteJwks('https://issuer.example/jwks', { fetch });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });

    it('reports a body that errors mid-stream as unreadable', async () => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          controller.error(new Error('socket reset'));
        },
      });
      const fetch = vi.fn<typeof globalThis.fetch>(() => Promise.resolve(new Response(stream)));
      const onRefreshError = vi.fn();
      const remote = new RemoteJwks('https://issuer.example/jwks', { fetch, onRefreshError });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
      expect(onRefreshError).toHaveBeenCalledWith(
        expect.objectContaining({ message: 'JWKS response could not be read' }),
      );
    });

    it('skips keys without kid, with an alg outside the allow-list, or that importKey refuses', async () => {
      const good = await publishedJwk(ed25519Pem(), 'good');
      const noKid = { ...(await publishedJwk()), kid: undefined };
      const badAlg = { ...(await publishedJwk(ed25519Pem(), 'bad-alg')), alg: 'HS256' };
      const noAlg = { ...(await publishedJwk(ed25519Pem(), 'no-alg')), alg: undefined };
      const tooSmall = await publishedJwk(ed25519Pem(), 'garbage');
      const refused = { ...tooSmall, x: 'AAAA' }; // not a valid public point
      const { remote } = await setup([noKid, badAlg, noAlg, refused, 'junk', null, good]);
      await expect(remote.resolver(header('good'))).resolves.toBeDefined();
      for (const kid of ['bad-alg', 'no-alg', 'garbage'])
        await expect(remote.resolver(header(kid))).rejects.toBeInstanceOf(TokenError);
    });

    it.each([1, 2, 3])('skips an RSA key with public exponent %i', async exponent => {
      const weak = { ...rsaPublicJwk(exponent), kid: 'weak', alg: 'RS256' };
      const good = { ...rsaPublicJwk(65_537), kid: 'good', alg: 'RS256' };
      const { remote } = await setup([weak, good]);
      await expect(remote.resolver(header('good', 'RS256'))).resolves.toBeDefined();
      await expect(remote.resolver(header('weak', 'RS256'))).rejects.toMatchObject({
        cause: { name: 'UnknownKid' },
      });
    });

    it('reports "no usable keys" when none survive', async () => {
      const { remote } = await setup([{ kty: 'OKP', kid: 'x', alg: 'HS256' }, 'junk']);
      await expect(remote.resolver(header('x'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
    });

    it('does not treat an empty keys array as an empty success', async () => {
      const onRefreshError = vi.fn();
      const { remote } = await setup([], { onRefreshError });
      await expect(remote.resolver(header('k1'))).rejects.toMatchObject({
        cause: { name: 'JwksUnavailable' },
      });
      expect(onRefreshError).toHaveBeenCalledWith(
        expect.objectContaining({ message: 'JWKS has no usable keys' }),
      );
    });

    it.each(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'])(
      'skips a fetched JWK carrying the private member %s',
      async member => {
        const leaked = { ...(await publishedJwk(ed25519Pem(), 'leaky')), [member]: 'AAAA' };
        const good = await publishedJwk(ed25519Pem(), 'good');
        const { remote } = await setup([leaked, good]);
        await expect(remote.resolver(header('good'))).resolves.toBeDefined();
        await expect(remote.resolver(header('leaky'))).rejects.toBeInstanceOf(TokenError);
      },
    );

    it('skips a JWK whose use is not "sig"', async () => {
      const enc = { ...(await publishedJwk(ed25519Pem(), 'enc')), use: 'enc' };
      const sig = { ...(await publishedJwk(ed25519Pem(), 'sig')), use: 'sig' };
      const { remote } = await setup([enc, sig]);
      await expect(remote.resolver(header('sig'))).resolves.toBeDefined();
      await expect(remote.resolver(header('enc'))).rejects.toBeInstanceOf(TokenError);
    });

    it('skips a JWK whose key_ops lacks "verify"', async () => {
      const signOnly = { ...(await publishedJwk(ed25519Pem(), 'so')), key_ops: ['sign'] };
      const notArray = { ...(await publishedJwk(ed25519Pem(), 'na')), key_ops: 'verify' };
      const ok = { ...(await publishedJwk(ed25519Pem(), 'ok')), key_ops: ['verify'] };
      const { remote } = await setup([signOnly, notArray, ok]);
      await expect(remote.resolver(header('ok'))).resolves.toBeDefined();
      await expect(remote.resolver(header('so'))).rejects.toBeInstanceOf(TokenError);
      await expect(remote.resolver(header('na'))).rejects.toBeInstanceOf(TokenError);
    });

    it('does not import a leaked private key (real d) as a signing key', async () => {
      const { privateKey } = generateKeyPairSync('ed25519');
      const withD = { ...privateKey.export({ format: 'jwk' }), kid: 'priv', alg: 'Ed25519' };
      const good = await publishedJwk(ed25519Pem(), 'good');
      const { remote } = await setup([withD, good]);
      await expect(remote.resolver(header('priv'))).rejects.toBeInstanceOf(TokenError);
    });

    it('last key wins is gone: duplicate kids make that kid unusable, the others still work', async () => {
      const a = await publishedJwk(ed25519Pem(), 'dup');
      const b = await publishedJwk(ed25519Pem(), 'dup');
      const c = await publishedJwk(ed25519Pem(), 'dup');
      const good = await publishedJwk(ed25519Pem(), 'good');
      const { remote } = await setup([a, b, c, good]);
      await expect(remote.resolver(header('dup'))).rejects.toBeInstanceOf(TokenError);
      await expect(remote.resolver(header('good'))).resolves.toBeDefined();
    });

    it('keeps messages free of response content and URL credentials', async () => {
      const leaky = (): Response => new Response('S3CRET-BODY not json');
      const url = 'https://user:pass@issuer.example/jwks';
      const dump = (e: unknown) =>
        `${(e as Error).message} ${JSON.stringify((e as Error).cause)} ${JSON.stringify((e as Error).cause, ['message', 'cause'])}`;

      // Nothing cached: the rejection is clean.
      const cold = new RemoteJwks(url, { fetch: () => Promise.resolve(leaky()) });
      const failure = await cold.resolver(header('k1')).catch((e: unknown) => e);
      expect(dump(failure)).not.toMatch(/S3CRET|pass/);

      // Cached keys: the refresh error handed to the operator callback is clean too.
      const onRefreshError = vi.fn();
      const { remote, fetch, advance } = await setup(undefined, { onRefreshError });
      await remote.resolver(header('k1'));
      fetch.mockImplementationOnce(() => Promise.resolve(leaky()));
      advance(10 * 60_000);
      await remote.resolver(header('k1'));
      await vi.waitFor(() => expect(onRefreshError).toHaveBeenCalledTimes(1));
      expect(dump(onRefreshError.mock.calls[0][0])).not.toMatch(/S3CRET|pass/);
    });
  });

  describe('with verifyJwt', () => {
    it('verifies a token end to end and rejects an unknown kid as TokenError', async () => {
      const pair = ed25519Pem();
      const signer = await importKey({ privateKey: pair.privateKey });
      const { remote } = await setup([{ ...signer.publicJwk }]);
      const typ = { values: ['JWT'] };
      const options = { issuer: 'iss', audience: 'aud', algorithms: ['Ed25519'] as const, typ };
      const token = await signJwt(
        signer,
        { sub: 'u1' },
        { issuer: 'iss', audience: 'aud', expiresIn: 60 },
      );
      await expect(verifyJwt(token, remote.resolver, options)).resolves.toMatchObject({
        sub: 'u1',
      });

      const other = await importKey({ privateKey: rsaPem(2048).privateKey, alg: 'RS256' });
      const foreign = await signJwt(
        other,
        { sub: 'u1' },
        { issuer: 'iss', audience: 'aud', expiresIn: 60 },
      );
      await expect(
        verifyJwt(foreign, remote.resolver, { ...options, algorithms: ['RS256'] }),
      ).rejects.toBeInstanceOf(TokenError);
    });
  });
  describe('ML-DSA-65', () => {
    const mlDsaJwk = async (kid: string) => {
      const pair = mlDsaPem();
      const signer = await importKey({ privateKey: pair.privateKey, alg: 'ML-DSA-65', kid });
      return { signer, jwk: { ...signer.publicJwk, kid } as PublicJwkJson };
    };
    const claimsOptions = { issuer: 'iss', audience: 'aud' };

    it.runIf(mlDsaSupported())('verifies an ML-DSA-65 token from a fetched JWKS', async () => {
      const { signer, jwk } = await mlDsaJwk('m1');
      const { remote } = await setup([jwk]);
      const token = await signJwt(signer, { sub: 'u1' }, { ...claimsOptions, expiresIn: 60 });
      await expect(
        verifyJwt(token, remote.resolver, { ...claimsOptions, algorithms: ['ML-DSA-65'], typ: 'any' }),
      ).resolves.toMatchObject({ sub: 'u1' });
    });

    it.runIf(mlDsaSupported())('skips a JWKS entry carrying priv', async () => {
      const { jwk } = await mlDsaJwk('m1');
      const edSigner = await importKey({ privateKey: ed25519Pem().privateKey, kid: 'k1' });
      const sibling = { ...edSigner.publicJwk, kid: 'k1' } as PublicJwkJson;
      // `priv: 'AAAA'` is intentionally not a valid key: the entry is skipped by the private-member check.
      const { remote } = await setup([{ ...jwk, priv: 'AAAA' }, sibling]);
      // Per-entry skip: the valid sibling still resolves, the priv entry's kid is unknown.
      const token = await signJwt(edSigner, { sub: 'u1' }, { ...claimsOptions, expiresIn: 60 });
      await expect(
        verifyJwt(token, remote.resolver, { ...claimsOptions, algorithms: ['Ed25519'], typ: 'any' }),
      ).resolves.toMatchObject({ sub: 'u1' });
      await expect(remote.resolver(header('m1', 'ML-DSA-65'))).rejects.toMatchObject({
        name: 'TokenError',
        cause: { name: 'UnknownKid' },
      });
    });

    it.runIf(mlDsaSupported())('skips an AKP key whose alg is not in algorithms', async () => {
      const { jwk } = await mlDsaJwk('m1');
      const { remote } = await setup([jwk, await publishedJwk(ed25519Pem(), 'k1')], {
        algorithms: ['Ed25519'],
      });
      await expect(remote.resolver(header('k1'))).resolves.toBeDefined();
      await expect(remote.resolver(header('m1', 'ML-DSA-65'))).rejects.toMatchObject({
        cause: { name: 'AlgorithmNotAllowed' },
      });
    });

    it.runIf(mlDsaSupported())(
      'skips the AKP key in the cache when ML-DSA-65 is not in algorithms',
      async () => {
        const { jwk } = await mlDsaJwk('m1');
        const { remote } = await setup([jwk, await publishedJwk(ed25519Pem(), 'k1')], {
          algorithms: ['Ed25519', 'ES256'],
        });
        await remote.resolver(header('k1'));
        await expect(remote.resolver(header('m1', 'Ed25519'))).rejects.toMatchObject({
          cause: { name: 'UnknownKid' },
        });
      },
    );

    // Needs no ML-DSA support: only the header names ML-DSA-65, the JWKS holds an Ed25519 key.
    it('rejects a token whose header alg ML-DSA-65 maps to an Ed25519 kid', async () => {
      const { remote } = await setup();
      await expect(remote.resolver(header('k1', 'ML-DSA-65'))).rejects.toMatchObject({
        name: 'TokenError',
        cause: { name: 'AlgorithmMismatch' },
      });
    });

    it.runIf(mlDsaSupported())(
      'rejects an Ed25519-header token whose kid maps to an ML-DSA-65 key',
      async () => {
        const { jwk } = await mlDsaJwk('m1');
        const { remote } = await setup([jwk]);
        await expect(remote.resolver(header('m1', 'Ed25519'))).rejects.toMatchObject({
          name: 'TokenError',
          cause: { name: 'AlgorithmMismatch' },
        });
      },
    );

    it.runIf(mlDsaSupported())('a 3-key ML-DSA-65 JWKS fits under the 64 KiB cap', async () => {
      const keys = await Promise.all(
        ['m1', 'm2', 'm3'].map(async kid => (await mlDsaJwk(kid)).jwk),
      );
      const size = Buffer.byteLength(JSON.stringify({ keys }));
      expect(size).toBeLessThan(65_536);
      const { remote } = await setup(keys);
      for (const kid of ['m1', 'm2', 'm3']) {
        await expect(remote.resolver(header(kid, 'ML-DSA-65'))).resolves.toMatchObject({
          type: 'public',
        });
      }
    });

    it.runIf(!mlDsaSupported())(
      'an ML-DSA key in the JWKS is skipped, Ed25519 keys still verify',
      async () => {
        const akp = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'm1', pub: 'AAAA' };
        const { remote } = await setup([akp, await publishedJwk()]);
        await expect(remote.resolver(header('k1'))).resolves.toMatchObject({ type: 'public' });
        await expect(remote.resolver(header('m1', 'ML-DSA-65'))).rejects.toBeInstanceOf(TokenError);
      },
    );

    it.runIf(!mlDsaSupported())(
      'reports skipped ML-DSA keys to onRefreshError once per refresh, with a fixed message',
      async () => {
        const onRefreshError = vi.fn();
        const akp = (kid: string) => ({ kty: 'AKP', alg: 'ML-DSA-65', kid, pub: 'AAAA' });
        const { remote, advance } = await setup([akp('m1'), akp('m2'), await publishedJwk()], {
          onRefreshError,
        });
        await expect(remote.resolver(header('k1'))).resolves.toMatchObject({ type: 'public' });
        expect(onRefreshError).toHaveBeenCalledTimes(1);
        const [error] = onRefreshError.mock.calls[0] as [Error];
        expect(error).toBeInstanceOf(Error);
        expect(error.message).toBe('ML-DSA-65 key skipped: requires Node >= 24.7.0');
        expect(JSON.stringify([error.message, error.cause])).not.toMatch(/m1|m2|AAAA/);
        advance(30_000);
        await expect(remote.resolver(header('unknown'))).rejects.toBeInstanceOf(TokenError);
        expect(onRefreshError).toHaveBeenCalledTimes(2);
      },
    );

    it('does not report keys skipped for other reasons', async () => {
      const onRefreshError = vi.fn();
      const akp = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'm1', pub: 'AAAA' };
      const { remote } = await setup(
        [akp, { kty: 'OKP', alg: 'Ed25519', kid: 'bad' }, await publishedJwk()],
        {
          algorithms: ['Ed25519'],
          onRefreshError,
        },
      );
      await expect(remote.resolver(header('k1'))).resolves.toMatchObject({ type: 'public' });
      expect(onRefreshError).not.toHaveBeenCalled();
    });
  });
});
