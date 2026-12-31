import crypto from 'node:crypto';
import os from 'node:os';
import { assertArgon2Available, runArgon2 } from './argon2';
import { normalizePassword } from './normalize';
import { readOwnOptions } from './own-options';
import { applyPepper } from './pepper';
import { formatPhc, parsePhc, type PhcHash, type PhcLimits } from './phc';
import { createSemaphore, type Limiter } from './semaphore';

/**
 * A pepper secret for the password hasher, identified by `id` (recorded in the hash as `pv=<id>`).
 */
export interface PepperInput {
  /** 1-32 characters from `[A-Za-z0-9_-]`; unique among the peppers. */
  id: string;
  /**
   * At least 32 bytes and not all zero. The hasher copies it; the caller keeps ownership of the original.
   */
  secret: Uint8Array;
  /** Marks the pepper used for new hashes. Exactly one pepper must be `current`. */
  current?: boolean;
}

/**
 * Options for `createPasswordHasher`: argon2id cost, peppers and concurrency. Unknown keys are rejected.
 */
export interface PasswordHasherOptions {
  /** Default 19456 (19 MiB); 19456 to 1048576 (1 GiB). */
  memoryKiB?: number;
  /** Default 2; 2 to 64. */
  passes?: number;
  /** Default 1; 1 to 16. */
  parallelism?: number;
  /**
   * Up to 64 peppers; none by default. Lets a pepper rotate: older ids still verify and `needsRehash` flags them.
   */
  peppers?: readonly PepperInput[];
  /** Default false. Accept hashes without `pv` while peppers are configured (migration only). */
  allowUnpepperedHashes?: boolean;
  /**
   * Default min(os.availableParallelism(), UV_THREADPOOL_SIZE - 1), at least 1: leaves a
   * libuv thread for fs / dns / zlib. Integer 1 to 256.
   */
  maxConcurrency?: number;
  /**
   * Most calls that may wait for a slot. One more rejects at once with `PasswordQueueFullError`.
   * Default: no limit. Integer from 0 (never wait).
   */
  maxQueue?: number;
  /**
   * Default 262144 (256 MiB); 19456 to 1048576. Stored hashes up to max(memoryKiB, this) verify;
   * above it they are malformed (false). Raise it before lowering memoryKiB under stored costs.
   */
  maxStoredMemoryKiB?: number;
  /** Default 16; 2 to 64. Stored passes ceiling is max(passes, this), same rule as memory. */
  maxStoredPasses?: number;
}

/**
 * argon2id password hashing over PHC strings. Every call goes through one concurrency limiter: with
 * `maxQueue` set, `hash`, `verify` and `verifyDummy` reject with `PasswordQueueFullError` when it is full.
 */
export interface PasswordHasher {
  /** Hashes the password (NFKC-normalised, non-empty, at most 1024 UTF-8 bytes) into a PHC string. */
  hash(password: string): Promise<string>;
  /**
   * Checks a password against a stored hash. Resolves `false` for a wrong password and for a malformed, over-ceiling or unknown-pepper hash (a dummy hash is computed), never throwing on the hash.
   */
  verify(hash: string, password: string): Promise<boolean>;
  /**
   * True when the hash is weaker than the configured parameters, has a short salt or tag, or was made with a pepper that is not the current one.
   */
  needsRehash(hash: string): boolean;
  /**
   * Runs a dummy verification and resolves `false`, so a login for an unknown user takes as long as a real one.
   */
  verifyDummy(password: string): Promise<false>;
}

interface Pepper {
  readonly id: string;
  readonly secret: Buffer;
}

interface ResolvedOptions {
  readonly memoryKiB: number;
  readonly passes: number;
  readonly parallelism: number;
  readonly peppers: ReadonlyMap<string, Pepper>;
  readonly current: Pepper | undefined;
  readonly allowUnpepperedHashes: boolean;
  readonly maxConcurrency: number;
  readonly maxQueue: number;
  readonly limits: PhcLimits;
}

const OPTIONS_ERROR = 'invalid password hasher options';
/** Most peppers in one hasher: far above any real rotation, and a bound on boot work. */
const MAX_PEPPERS = 64;
const PASSWORD_ERROR = 'invalid password';
const SALT_BYTES = 16;
const TAG_BYTES = 32;
const MIN_PEPPER_BYTES = 32;
const PEPPER_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;
const DEFAULT_STORED_MAX_M = 262144;
const DEFAULT_STORED_MAX_T = 16;
const MAX_CONCURRENCY = 256;
// Fixed inputs for dummy work: only the cost matters, never the result.
const DUMMY_SALT = Buffer.alloc(SALT_BYTES, 0x5a);
const DUMMY_MESSAGE = Buffer.alloc(TAG_BYTES, 0xa5);

const OPTION_KEYS: ReadonlySet<PropertyKey> = new Set([
  'memoryKiB',
  'passes',
  'parallelism',
  'peppers',
  'allowUnpepperedHashes',
  'maxConcurrency',
  'maxQueue',
  'maxStoredMemoryKiB',
  'maxStoredPasses',
]);
const PEPPER_KEYS: ReadonlySet<PropertyKey> = new Set(['id', 'secret', 'current']);

const fail = (): never => {
  throw new Error(OPTIONS_ERROR);
};

function intOption(value: unknown, fallback: number, min: number, max: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    return fail();
  }
  return value;
}

function resolvePepper(input: unknown): Pepper & { current: boolean | undefined } {
  if (typeof input !== 'object' || input === null) return fail();
  const { id, secret, current } = readOwnOptions(input, PEPPER_KEYS, fail);
  if (typeof id !== 'string' || !PEPPER_ID_RE.test(id)) return fail();
  if (current !== undefined && typeof current !== 'boolean') return fail();
  return { id, secret: pepperCopy(secret), current };
}

/**
 * %TypedArray%.prototype[Symbol.toStringTag] getter, captured at load. It reads the internal
 * [[TypedArrayName]] slot: undefined for any non-typed-array (a spoofed prototype, an own
 * toStringTag, a Proxy, a DataView), and it never runs user code.
 */
const typedArrayName = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype) as object,
  Symbol.toStringTag,
)?.get as () => unknown;

/** True only for a real Uint8Array (Buffer included), checked by internal slot. */
function isRealUint8Array(value: unknown): value is Uint8Array {
  return Reflect.apply(typedArrayName, value, []) === 'Uint8Array';
}

/**
 * Private, unpooled copy of a pepper secret (the caller's array is never retained). Only a real
 * Uint8Array is accepted (internal slot, not instanceof: a spoofed array-like would be copied
 * element by element). The length is checked on a `new Uint8Array(secret)` copy (internal length
 * slot, never an overridable `byteLength` / `length`); the intermediate copy is zeroed.
 */
function pepperCopy(secret: unknown): Buffer {
  let tmp: Uint8Array;
  try {
    if (!isRealUint8Array(secret)) return fail();
    // Inside the try: copying a detached buffer throws.
    tmp = new Uint8Array(secret);
  } catch {
    return fail();
  }
  try {
    if (tmp.length < MIN_PEPPER_BYTES) return fail();
    // An all-zero secret is no pepper (e.g. a buffer zeroed before the hasher copied it).
    let nonZero = 0;
    for (let i = 0; i < tmp.length; i++) nonZero |= tmp[i] as number;
    if (nonZero === 0) return fail();
    const copy = Buffer.alloc(tmp.length);
    copy.set(tmp);
    return copy;
  } finally {
    tmp.fill(0);
  }
}

function resolvePeppers(input: unknown): {
  map: Map<string, Pepper>;
  current: Pepper | undefined;
} {
  const map = new Map<string, Pepper>();
  // `current` is always an own property, so a polluted Object.prototype.current is never read instead.
  if (input === undefined) return { map, current: undefined };
  // Array.from visits holes (as undefined), so a sparse array fails like any bad entry. The copy
  // is taken first so a throwing Proxy trap or index getter gives the constant message.
  let entries: unknown[];
  try {
    // Inside the try: Array.isArray throws on a revoked Proxy.
    if (!Array.isArray(input)) return fail();
    // Checked before the copy, so a huge (sparse) length is never walked; a Proxy that lies
    // about it is caught by the check on the copy below.
    if ((input as unknown[]).length > MAX_PEPPERS) return fail();
    entries = Array.from(input as unknown[]);
    // A hole reads through to a polluted Object.prototype[0]: every entry has to be an own one.
    if (!entries.every((_, i) => Object.hasOwn(input, i))) return fail();
  } catch {
    return fail();
  }
  if (entries.length > MAX_PEPPERS) return fail();
  // Array.from (not .map): species / Array.prototype.constructor pollution cannot redirect it.
  const resolved = Array.from(entries, resolvePepper);
  for (const p of resolved) {
    if (map.has(p.id)) fail();
    map.set(p.id, Object.freeze({ id: p.id, secret: p.secret }));
  }
  if (resolved.length === 0) return { map, current: undefined };
  // A plain loop, not .filter: species / Array.prototype.constructor pollution cannot fake the count.
  let explicit = 0;
  let currentId: string | undefined;
  for (const p of resolved) {
    if (p.current !== true) continue;
    explicit++;
    currentId = p.id;
  }
  // A single pepper is current implicitly, unless it says current: false.
  const sole = resolved[0] as Pepper & { current: boolean | undefined };
  if (explicit === 0 && resolved.length === 1 && sole.current !== false) {
    explicit = 1;
    currentId = sole.id;
  }
  if (explicit !== 1) return fail();
  return { map, current: map.get(currentId as string) };
}

/**
 * min(cores, threadpool - 1, 256), at least 1. libuv reads UV_THREADPOOL_SIZE (default 4,
 * max 1024) once at startup; an unparsable value falls back to 4 like libuv does.
 */
export function defaultConcurrency(cores: number, threadpoolSize: string | undefined): number {
  const parsed = Number(threadpoolSize);
  const pool = Number.isInteger(parsed) && parsed > 0 ? Math.min(parsed, 1024) : 4;
  return Math.max(1, Math.min(cores, pool - 1, MAX_CONCURRENCY));
}

function resolveOptions(options: unknown): ResolvedOptions {
  if (options === undefined) options = {};
  if (typeof options !== 'object' || options === null) return fail();
  try {
    // Array.isArray throws on a revoked Proxy.
    if (Array.isArray(options)) return fail();
  } catch {
    return fail();
  }
  const o = readOwnOptions(options, OPTION_KEYS, fail);
  const memoryKiB = intOption(o.memoryKiB, 19456, 19456, 1048576);
  const passes = intOption(o.passes, 2, 2, 64);
  const parallelism = intOption(o.parallelism, 1, 1, 16);
  // An own variable only: process.env inherits from Object.prototype.
  const threadpoolSize = Object.hasOwn(process.env, 'UV_THREADPOOL_SIZE')
    ? process.env.UV_THREADPOOL_SIZE
    : undefined;
  const maxConcurrency = intOption(
    o.maxConcurrency,
    defaultConcurrency(os.availableParallelism(), threadpoolSize),
    1,
    MAX_CONCURRENCY,
  );
  const maxQueue = intOption(o.maxQueue, Number.POSITIVE_INFINITY, 0, Number.MAX_SAFE_INTEGER);
  const maxStoredMemoryKiB = intOption(o.maxStoredMemoryKiB, DEFAULT_STORED_MAX_M, 19456, 1048576);
  const maxStoredPasses = intOption(o.maxStoredPasses, DEFAULT_STORED_MAX_T, 2, 64);
  if (o.allowUnpepperedHashes !== undefined && typeof o.allowUnpepperedHashes !== 'boolean') {
    fail();
  }
  const { map, current } = resolvePeppers(o.peppers);
  return Object.freeze({
    memoryKiB,
    passes,
    parallelism,
    peppers: map,
    current,
    allowUnpepperedHashes: o.allowUnpepperedHashes === true,
    maxConcurrency,
    maxQueue,
    limits: Object.freeze({
      maxM: Math.max(memoryKiB, maxStoredMemoryKiB),
      maxT: Math.max(passes, maxStoredPasses),
    }),
  });
}

/** Argon2 message for a stored hash, or undefined when this hasher must refuse it. */
function messageFor(cfg: ResolvedOptions, stored: PhcHash, password: Buffer): Buffer | undefined {
  if (stored.pv !== undefined) {
    const pepper = cfg.peppers.get(stored.pv);
    return pepper ? applyPepper(pepper.secret, password) : undefined;
  }
  if (cfg.peppers.size === 0 || cfg.allowUnpepperedHashes) return password;
  return undefined;
}

function currentMessage(cfg: ResolvedOptions, password: Buffer): Buffer {
  return cfg.current ? applyPepper(cfg.current.secret, password) : password;
}

function needsRehash(cfg: ResolvedOptions, hash: unknown): boolean {
  try {
    const stored = parsePhc(hash, cfg.limits);
    if (!stored) return true;
    if (stored.m < cfg.memoryKiB || stored.t < cfg.passes || stored.p < cfg.parallelism) {
      return true;
    }
    if (stored.salt.length < SALT_BYTES || stored.tag.length < TAG_BYTES) return true;
    return stored.pv !== cfg.current?.id;
  } catch {
    return true;
  }
}

/**
 * Argon2id password hasher (native `crypto.argon2`, async). Hashes are PHC strings;
 * `pv=<id>` records the pepper. Every argon2 call goes through one FIFO semaphore.
 */
export function createPasswordHasher(options?: PasswordHasherOptions): PasswordHasher {
  assertArgon2Available();
  const cfg = resolveOptions(options);
  const limit: Limiter = createSemaphore(cfg.maxConcurrency, cfg.maxQueue);

  const argon2 = (message: Buffer, nonce: Buffer, m: number, t: number, p: number, tagLength: number) =>
    limit(() => runArgon2({ message, nonce, memory: m, passes: t, parallelism: p, tagLength }));

  // Same cost as a real hash with current params; result discarded.
  const dummy = async (password: Buffer | undefined): Promise<void> => {
    const message = password ? currentMessage(cfg, password) : DUMMY_MESSAGE;
    await argon2(message, DUMMY_SALT, cfg.memoryKiB, cfg.passes, cfg.parallelism, TAG_BYTES);
  };

  return Object.freeze({
    async hash(password: string): Promise<string> {
      const normalized = normalizePassword(password);
      if (!normalized) throw new Error(PASSWORD_ERROR);
      const salt = crypto.randomBytes(SALT_BYTES);
      const message = currentMessage(cfg, normalized);
      const tag = await argon2(message, salt, cfg.memoryKiB, cfg.passes, cfg.parallelism, TAG_BYTES);
      const { memoryKiB: m, passes: t, parallelism: p } = cfg;
      return formatPhc({ m, t, p, pv: cfg.current?.id, salt, tag });
    },

    async verify(hash: string, password: string): Promise<boolean> {
      const normalized = normalizePassword(password);
      const stored = parsePhc(hash, cfg.limits);
      const message = normalized && stored ? messageFor(cfg, stored, normalized) : undefined;
      if (!stored || !message) {
        await dummy(normalized);
        return false;
      }
      const tag = await argon2(message, stored.salt, stored.m, stored.t, stored.p, stored.tag.length);
      return crypto.timingSafeEqual(tag, stored.tag);
    },

    needsRehash(hash: string): boolean {
      return needsRehash(cfg, hash);
    },

    async verifyDummy(password: string): Promise<false> {
      await dummy(normalizePassword(password));
      return false;
    },
  });
}
