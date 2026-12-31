import { createHash } from 'node:crypto';
import { MAX_PASSWORD_BYTES, nfkc } from './normalize';
import { isArray, readOwnOptions } from './own-options';

/** Looks a password up in a breach corpus. */
export interface BreachChecker {
  /**
   * Resolves true when the password is known to be breached. `checkPassword` passes the password after
   * NFKC normalization, the form that is hashed: a list of your own has to be normalized too.
   */
  isBreached(password: string): Promise<boolean>;
}

/** Options for `hibpBreachChecker`. Unknown keys are rejected. */
export interface HibpOptions {
  /** Default 2000; 1 to 2147483647. Covers the whole request including the body. */
  timeoutMs?: number;
  /** Default false (fail-open). When true, failures reject with `Error('breach check failed')`. */
  failClosed?: boolean;
  /** Called on every failure; never receives the password, its hash or the hash prefix. */
  onError?: (error: unknown) => void;
  /** Injectable for tests. Default: global fetch. */
  fetch?: typeof fetch;
  /** Default 1; positive integer. Minimum breach count that counts as breached. */
  minCount?: number;
}

const OPTIONS_ERROR = 'invalid breach checker options';
const FAILED_ERROR = 'breach check failed';
const RANGE_URL = 'https://api.pwnedpasswords.com/range/';
const MAX_BODY_BYTES = 1024 * 1024;
/** Longest delay setTimeout takes: a longer one fires after 1 ms, and every check would time out. */
const MAX_TIMEOUT_MS = 2 ** 31 - 1;
const PREFIX_LEN = 5;
const SUFFIX_RE = /^[0-9A-F]{35}$/;
const COUNT_RE = /^[0-9]{1,15}$/;
const OPTION_KEYS: ReadonlySet<PropertyKey> = new Set([
  'timeoutMs',
  'failClosed',
  'onError',
  'fetch',
  'minCount',
]);

const fail = (): never => {
  throw new Error(OPTIONS_ERROR);
};

function positiveInt(value: unknown, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) return fail();
  return value;
}

/** Private failure with a fixed message: no cause, so nothing upstream (URL, hash) can ride along. */
const failed = (reason: string): Error => new Error(`${FAILED_ERROR}: ${reason}`);

/** Reads the body as text, cancelling the stream as soon as it passes MAX_BODY_BYTES. */
async function readCapped(response: Response): Promise<string> {
  const stream = response.body;
  if (stream === null) throw failed('empty body');
  const reader = stream.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let total = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) throw failed('response too large');
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    if (error instanceof Error && error.message.startsWith(`${FAILED_ERROR}: `)) throw error;
    // Raw stream/decoder errors can carry the URL (hash prefix): replace them.
    throw failed(error instanceof TypeError ? 'malformed response' : 'body read failed');
  }
}

/**
 * Returns the highest count recorded for `suffix`; 0 when absent. Throws on any malformed line, and on
 * a body without lines: every prefix has entries, so an empty one is not an answer.
 */
function countFor(body: string, suffix: string): number {
  let found = 0;
  let lines = 0;
  for (const raw of body.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line === '') continue;
    const sep = line.indexOf(':');
    const lineSuffix = sep === -1 ? '' : line.slice(0, sep).toUpperCase();
    const count = sep === -1 ? '' : line.slice(sep + 1);
    if (!SUFFIX_RE.test(lineSuffix) || !COUNT_RE.test(count)) throw failed('malformed response');
    lines++;
    if (lineSuffix === suffix) found = Math.max(found, Number(count));
  }
  if (lines === 0) throw failed('empty body');
  return found;
}

/**
 * Null-prototype fetch init with every member set explicitly, so a polluted Object.prototype
 * (`body`, `method`, `credentials`, `dispatcher`, ...) cannot reach the request.
 */
function requestInit(signal: AbortSignal): RequestInit {
  const headers = new Headers();
  headers.set('Add-Padding', 'true');
  return Object.assign(Object.create(null) as RequestInit, {
    method: 'GET',
    headers,
    redirect: 'error' as const,
    signal,
  });
}

/**
 * Breach checker backed by the Have I Been Pwned range API (k-anonymity: only a 5-character SHA-1
 * prefix leaves the process, with `Add-Padding`, no redirects and a 1 MiB response cap).
 * Fail-open by default: a failure resolves false and calls `onError`; `failClosed` rejects instead.
 */
export function hibpBreachChecker(options?: HibpOptions): BreachChecker {
  const o = (options === undefined ? {} : options) as unknown;
  if (typeof o !== 'object' || o === null || isArray(o, fail)) return fail();
  const raw = readOwnOptions(o, OPTION_KEYS, fail);
  const timeoutMs = positiveInt(raw.timeoutMs, 2000);
  if (timeoutMs > MAX_TIMEOUT_MS) return fail();
  const minCount = positiveInt(raw.minCount, 1);
  if (raw.failClosed !== undefined && typeof raw.failClosed !== 'boolean') return fail();
  if (raw.onError !== undefined && typeof raw.onError !== 'function') return fail();
  if (raw.fetch !== undefined && typeof raw.fetch !== 'function') return fail();
  const failClosed = raw.failClosed === true;
  const onError = raw.onError as ((error: unknown) => void) | undefined;
  const doFetch = (raw.fetch as typeof fetch | undefined) ?? globalThis.fetch;

  async function lookup(password: unknown): Promise<boolean> {
    if (typeof password !== 'string' || password.length > MAX_PASSWORD_BYTES * 2) {
      throw failed('invalid password');
    }
    // A lone surrogate would hash as U+FFFD (colliding with other inputs): invalid like non-strings.
    if (!password.isWellFormed()) throw failed('invalid password');
    const digest = createHash('sha1').update(nfkc(password), 'utf8').digest('hex').toUpperCase();
    const prefix = digest.slice(0, PREFIX_LEN);
    const suffix = digest.slice(PREFIX_LEN);

    const controller = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    const timedOut = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(failed('timeout'));
      }, timeoutMs);
    });
    const work = (async () => {
      let response: Response;
      try {
        response = await doFetch(`${RANGE_URL}${prefix}`, requestInit(controller.signal));
      } catch {
        // The underlying error can carry the request URL (hash prefix): drop it.
        throw failed('request failed');
      }
      if (response.status !== 200) {
        await response.body?.cancel().catch(() => undefined);
        throw failed('unexpected status');
      }
      return countFor(await readCapped(response), suffix) >= minCount;
    })();
    // The loser of the race must not surface as an unhandled rejection.
    work.catch(() => undefined);
    try {
      return await Promise.race([work, timedOut]);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  return {
    async isBreached(password: string): Promise<boolean> {
      let failure: Error;
      try {
        return await lookup(password);
      } catch (error) {
        failure = error instanceof Error ? error : failed('unknown');
      }
      try {
        onError?.(failure);
      } catch {
        // A throwing logger must not change the outcome.
      }
      // Generic error on purpose: no cause, so nothing derived from the password rides along.
      if (failClosed) throw new Error(FAILED_ERROR);
      return false;
    },
  };
}
