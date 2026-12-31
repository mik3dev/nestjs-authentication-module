import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { hibpBreachChecker } from './hibp';

const OPTIONS_ERROR = 'invalid breach checker options';
const PASSWORD = 'password';
const SUFFIX = '1E4C9B93F3F0682250B6CF8331B7EE68FD8';

const body = (text: string, status = 200): Response => new Response(text, { status });
const fakeFetch = (text: string, status = 200) =>
  vi.fn<typeof fetch>(async () => body(text, status));

describe('hibpBreachChecker request', () => {
  it('sends a k-anonymity range request', async () => {
    const f = fakeFetch(`${SUFFIX}:3\r\n`);
    await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD);
    expect(f).toHaveBeenCalledTimes(1);
    const [url, init] = f.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://api.pwnedpasswords.com/range/5BAA6');
    expect(new Headers(init.headers).get('Add-Padding')).toBe('true');
    expect(init.redirect).toBe('error');
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it('never sends the full hash or password', async () => {
    const f = fakeFetch('');
    await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD);
    const sent = JSON.stringify(f.mock.calls);
    expect(sent).not.toContain(SUFFIX);
    expect(sent).not.toContain('5BAA61E4C9B93F3F');
  });

  it('hashes the NFKC form', async () => {
    const f = fakeFetch('');
    await hibpBreachChecker({ fetch: f as never }).isBreached('ﬁnance1');
    const expected = createHash('sha1').update('finance1', 'utf8').digest('hex').toUpperCase();
    expect(f.mock.calls[0]?.[0]).toBe(`https://api.pwnedpasswords.com/range/${expected.slice(0, 5)}`);
  });
});

describe('hibpBreachChecker matching', () => {
  it('true on a hit with count > 0', async () => {
    const f = fakeFetch(`0018A45C4D1DEF81644B54AB7F969B88D65:1\n${SUFFIX}:3\n`);
    expect(await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD)).toBe(true);
  });

  it('false on padded zero count', async () => {
    const f = fakeFetch(`${SUFFIX}:0\n`);
    expect(await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD)).toBe(false);
  });

  it('a body with only padding lines is a valid answer', async () => {
    const f = fakeFetch(`${'A'.repeat(35)}:0\r\n${'B'.repeat(35)}:0\r\n`);
    const onError = vi.fn();
    const checker = hibpBreachChecker({ fetch: f as never, failClosed: true, onError });
    expect(await checker.isBreached(PASSWORD)).toBe(false);
    expect(onError).not.toHaveBeenCalled();
  });

  it('respects minCount', async () => {
    const f = () => fakeFetch(`${SUFFIX}:3\n`) as never;
    expect(await hibpBreachChecker({ fetch: f(), minCount: 5 }).isBreached(PASSWORD)).toBe(false);
    expect(await hibpBreachChecker({ fetch: f(), minCount: 3 }).isBreached(PASSWORD)).toBe(true);
  });

  it('false on a miss', async () => {
    const f = fakeFetch('0018A45C4D1DEF81644B54AB7F969B88D65:1\n');
    expect(await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD)).toBe(false);
  });

  it('parses CRLF and lowercase hex', async () => {
    const f = fakeFetch(`AAAA${'0'.repeat(31)}:1\r\n${SUFFIX.toLowerCase()}:7\r\n`);
    expect(await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD)).toBe(true);
  });
});

describe('hibpBreachChecker failures', () => {
  const failures: Array<[string, () => typeof fetch]> = [
    ['status 500', () => fakeFetch('', 500) as never],
    ['status 302', () => fakeFetch('', 302) as never],
    ['status 204', () => fakeFetch('', 204) as never],
    ['fetch rejects', () => (async () => Promise.reject(new TypeError('boom'))) as never],
    ['timeout', () => ((_u: unknown, init: RequestInit) =>
      new Promise((_r, reject) => {
        init.signal?.addEventListener('abort', () => reject(init.signal?.reason));
      })) as never],
    ['never settles', () => (() => new Promise(() => {})) as never],
    ['oversized body', () => fakeFetch('A'.repeat(1024 * 1024 + 1)) as never],
    ['malformed line', () => fakeFetch('not a line\n') as never],
    ['bad count', () => fakeFetch(`${SUFFIX}:abc\n`) as never],
    ['short suffix', () => fakeFetch('ABC:1\n') as never],
    ['empty body', () => fakeFetch('') as never],
    ['blank lines only', () => fakeFetch('\r\n\n') as never],
    ['null body', () => (async () => new Response(null, { status: 200 })) as never],
  ];

  it.each(failures)('%s: fail-open false, onError once, no secrets', async (_n, make) => {
    const onError = vi.fn();
    const checker = hibpBreachChecker({ fetch: make(), timeoutMs: 20, onError });
    expect(await checker.isBreached(PASSWORD)).toBe(false);
    expect(onError).toHaveBeenCalledTimes(1);
    const err = onError.mock.calls[0]?.[0] as Error;
    expect(err).toBeInstanceOf(Error);
    const text = `${err.message}|${String(err.cause)}`;
    for (const secret of [PASSWORD, SUFFIX, '5BAA6', '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8']) {
      expect(text).not.toContain(secret);
    }
  });

  it.each(failures)('%s: failClosed rejects', async (_n, make) => {
    const onError = vi.fn();
    const checker = hibpBreachChecker({ fetch: make(), timeoutMs: 20, failClosed: true, onError });
    await expect(checker.isBreached(PASSWORD)).rejects.toThrow('breach check failed');
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('does not leak URL via fetch error cause', async () => {
    const onError = vi.fn();
    const f = async () => {
      throw new TypeError('fetch failed for https://api.pwnedpasswords.com/range/5BAA6');
    };
    await hibpBreachChecker({ fetch: f as never, onError }).isBreached(PASSWORD);
    const err = onError.mock.calls[0]?.[0] as Error;
    expect(err.message).not.toContain('5BAA6');
    expect(err.cause).toBeUndefined();
  });

  it('cancels the body stream when oversized', async () => {
    const cancel = vi.fn();
    const chunk = new Uint8Array(512 * 1024).fill(65);
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        sent += 1;
        c.enqueue(chunk);
      },
      cancel,
    });
    const f = async () => new Response(stream, { status: 200 });
    const onError = vi.fn();
    await hibpBreachChecker({ fetch: f as never, onError }).isBreached(PASSWORD);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(cancel).toHaveBeenCalled();
    expect(sent).toBeLessThan(10);
  });

  it('ignores an onError that throws (fail-open)', async () => {
    const checker = hibpBreachChecker({
      fetch: fakeFetch('', 500) as never,
      onError: () => {
        throw new Error('logger down');
      },
    });
    expect(await checker.isBreached(PASSWORD)).toBe(false);
  });

  it('ignores an onError that throws (fail-closed keeps the generic error)', async () => {
    const checker = hibpBreachChecker({
      fetch: fakeFetch('', 500) as never,
      failClosed: true,
      onError: () => {
        throw new Error('logger down');
      },
    });
    await expect(checker.isBreached(PASSWORD)).rejects.toThrow('breach check failed');
  });

  it('fails (not throws raw) for a non-string password', async () => {
    const onError = vi.fn();
    const f = fakeFetch('');
    const checker = hibpBreachChecker({ fetch: f as never, onError });
    expect(await checker.isBreached(undefined as never)).toBe(false);
    expect(f).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
  });
});

describe('hibpBreachChecker options validation', () => {
  it.each([
    ['timeoutMs 0', { timeoutMs: 0 }],
    ['timeoutMs float', { timeoutMs: 1.5 }],
    ['timeoutMs string', { timeoutMs: '5' }],
    ['timeoutMs over the setTimeout limit', { timeoutMs: 2 ** 31 }],
    ['minCount 0', { minCount: 0 }],
    ['minCount negative', { minCount: -1 }],
    ['fetch not function', { fetch: 'x' }],
    ['onError not function', { onError: 1 }],
    ['failClosed not boolean', { failClosed: 'yes' }],
    ['unknown key', { timeout: 5 }],
    ['symbol key', { [Symbol('x')]: 1 }],
    ['null', null],
    ['array', []],
  ])('throws for %s', (_n, options) => {
    expect(() => hibpBreachChecker(options as never)).toThrow(new Error(OPTIONS_ERROR));
  });

  it('accepts the longest timeout setTimeout can wait', async () => {
    const f = fakeFetch(`${SUFFIX}:3\n`);
    const checker = hibpBreachChecker({ fetch: f as never, timeoutMs: 2 ** 31 - 1 });
    expect(await checker.isBreached(PASSWORD)).toBe(true);
  });

  it('works with no options', () => {
    expect(typeof hibpBreachChecker().isBreached).toBe('function');
  });
});

describe('hibpBreachChecker generic failures', () => {
  const URL_LEAK = 'https://api.pwnedpasswords.com/range/5BAA6';
  const erroring = (): Response =>
    new Response(
      new ReadableStream({
        pull() {
          throw new Error(`socket reset ${URL_LEAK}`);
        },
      }),
      { status: 200 },
    );
  const badUtf8 = (): Response => new Response(new Uint8Array([0xff, 0xfe, 0xfd]), { status: 200 });

  it.each([
    ['stream read error', erroring],
    ['invalid UTF-8', badUtf8],
  ])('%s: fail-open returns false with a generic onError error', async (_n, make) => {
    const onError = vi.fn();
    const f = vi.fn<typeof fetch>(async () => make());
    expect(await hibpBreachChecker({ fetch: f as never, onError }).isBreached(PASSWORD)).toBe(false);
    const err = onError.mock.calls[0]?.[0] as Error;
    expect(err).toBeInstanceOf(Error);
    expect(err.message).toMatch(/^breach check failed: [a-z ]+$/);
    expect(err.message).not.toContain('pwnedpasswords');
    expect(err.message).not.toContain('socket');
    expect(err.cause).toBeUndefined();
  });

  it.each([
    ['stream read error', erroring],
    ['invalid UTF-8', badUtf8],
  ])('%s: fail-closed rejects with the constant error', async (_n, make) => {
    const onError = vi.fn();
    const f = vi.fn<typeof fetch>(async () => make());
    const caught = await hibpBreachChecker({ fetch: f as never, failClosed: true, onError })
      .isBreached(PASSWORD)
      .catch((e: unknown) => e);
    expect((caught as Error).message).toBe('breach check failed');
    expect((caught as Error).cause).toBeUndefined();
    expect((onError.mock.calls[0]?.[0] as Error).message).not.toContain('pwnedpasswords');
  });

  it('treats a lone surrogate as invalid input: no request, fail-open false, onError', async () => {
    const f = fakeFetch('');
    const onError = vi.fn();
    expect(await hibpBreachChecker({ fetch: f as never, onError }).isBreached('\uD800abc')).toBe(false);
    expect(onError).toHaveBeenCalledTimes(1);
    expect((onError.mock.calls[0]?.[0] as Error).message).toContain('breach check failed');
    expect(f).not.toHaveBeenCalled();
  });

  it('throws for a lone surrogate when failClosed', async () => {
    const f = fakeFetch('');
    await expect(
      hibpBreachChecker({ fetch: f as never, failClosed: true }).isBreached('\uDC00abc'),
    ).rejects.toThrow('breach check failed');
    expect(f).not.toHaveBeenCalled();
  });
});

describe('hibpBreachChecker options are own properties only', () => {
  it('ignores Object.prototype.timeoutMs / minCount / failClosed pollution', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.timeoutMs = -1; // invalid if it were read
    proto.minCount = 1000;
    proto.failClosed = true;
    try {
      const hit = hibpBreachChecker({ fetch: fakeFetch(`${SUFFIX}:3\r\n`) as never });
      await expect(hit.isBreached(PASSWORD)).resolves.toBe(true); // minCount stays 1
      const down = hibpBreachChecker({ fetch: fakeFetch('', 503) as never });
      await expect(down.isBreached(PASSWORD)).resolves.toBe(false); // still fail-open
    } finally {
      delete proto.timeoutMs;
      delete proto.minCount;
      delete proto.failClosed;
    }
  });

  it('maps a throwing getter or ownKeys trap to the constant message', () => {
    const getter = {
      get timeoutMs(): number {
        throw new Error('getter detail');
      },
    };
    expect(() => hibpBreachChecker(getter)).toThrow(new Error(OPTIONS_ERROR));
    const trap = new Proxy({}, { ownKeys: () => { throw new Error('trap detail'); } });
    expect(() => hibpBreachChecker(trap)).toThrow(new Error(OPTIONS_ERROR));
  });
});

describe('hibpBreachChecker request init', () => {
  it('sends a GET with no inherited body, method or credentials (Object.prototype pollution)', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    const polluted = { method: 'POST', body: 'x', credentials: 'include', dispatcher: {} };
    Object.assign(proto, polluted);
    try {
      const f = fakeFetch(`${SUFFIX}:3\r\n`);
      await hibpBreachChecker({ fetch: f as never }).isBreached(PASSWORD);
      const [, init] = f.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('GET');
      expect(init.body).toBeUndefined();
      expect(init.credentials).toBeUndefined();
      expect((init as Record<string, unknown>).dispatcher).toBeUndefined();
      expect(init.redirect).toBe('error');
    } finally {
      for (const k of Object.keys(polluted)) delete proto[k];
    }
  });
});

describe('hibpBreachChecker options from a revoked Proxy', () => {
  it('maps a revoked Proxy as the options to the constant message', () => {
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    expect(() => hibpBreachChecker(proxy as never)).toThrow(
      new Error('invalid breach checker options'),
    );
  });
});
