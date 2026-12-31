import crypto from 'node:crypto';
import { assertAvailable } from './availability';
import { decodeCanonical } from './base64url';
import {
  AES_KEY_BYTES,
  ID_RE,
  MAX_KEKS,
  OPTIONS_ERROR,
  XWING_PUBLIC_KEY_BYTES,
  XWING_SEED_BYTES,
} from './constants';
import { xwingKeyPair, xwingPublicKey, type XWingDecapKey, type XWingEncapKey } from './xwing';

/** One KEK entry. The variants are mutually exclusive: an xwing entry takes secretKey or publicKey. */
export type KekInput =
  | {
      /** Unique id, `[A-Za-z0-9_-]{1,32}`; stored in every sealed value. */
      id: string;
      /** AES-256 key wrap (RFC 3394). */
      mode: 'aes-kw';
      /** 32-byte AES key, as bytes or base64url. */
      key: Uint8Array | string;
      /** Not allowed on this entry (`never`). */
      secretKey?: never;
      /** Not allowed on this entry (`never`). */
      publicKey?: never;
      /** `true` marks the KEK that seals new values; exactly one entry has it. */
      current?: boolean;
    }
  | {
      /** Unique id, `[A-Za-z0-9_-]{1,32}`; stored in every sealed value. */
      id: string;
      /** X-Wing hybrid post-quantum KEM (ML-KEM-768 + X25519). */
      mode: 'xwing';
      /** 32-byte X-Wing seed, as bytes or base64url. Seals and opens. */
      secretKey: Uint8Array | string;
      /** Not allowed on this entry (`never`). */
      publicKey?: never;
      /** Not allowed on this entry (`never`). */
      key?: never;
      /** `true` marks the KEK that seals new values; exactly one entry has it. */
      current?: boolean;
    }
  | {
      /** Unique id, `[A-Za-z0-9_-]{1,32}`; stored in every sealed value. */
      id: string;
      /** X-Wing hybrid post-quantum KEM (ML-KEM-768 + X25519). */
      mode: 'xwing';
      /** 1216-byte X-Wing public key, as bytes or base64url. Seal-only: it cannot open. */
      publicKey: Uint8Array | string;
      /** Not allowed on this entry (`never`). */
      secretKey?: never;
      /** Not allowed on this entry (`never`). */
      key?: never;
      /** `true` marks the KEK that seals new values; exactly one entry has it. */
      current?: boolean;
    };

export type ParsedKek =
  | { readonly id: string; readonly mode: 'aes-kw'; readonly key: Buffer }
  | {
      readonly id: string;
      readonly mode: 'xwing';
      readonly encap: XWingEncapKey;
      readonly decap?: XWingDecapKey;
    };

export interface Keyring {
  readonly current: ParsedKek;
  readonly byId: ReadonlyMap<string, ParsedKek>;
}

const AES_KEYS: ReadonlySet<PropertyKey> = new Set(['id', 'mode', 'key', 'current']);
const XWING_SECRET_KEYS: ReadonlySet<PropertyKey> = new Set(['id', 'mode', 'secretKey', 'current']);
const XWING_PUBLIC_KEYS: ReadonlySet<PropertyKey> = new Set(['id', 'mode', 'publicKey', 'current']);

const fail = (): never => {
  throw new Error(OPTIONS_ERROR);
};

/**
 * Fails on any own key (string or symbol) outside `allowed`; a key set to undefined is still
 * known. A throwing Proxy `ownKeys` trap fails the same way.
 */
function assertKnownKeys(o: object, allowed: ReadonlySet<PropertyKey>): void {
  let known: boolean;
  try {
    known = Reflect.ownKeys(o).every((k) => allowed.has(k));
  } catch {
    return fail();
  }
  if (!known) fail();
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

/** True when every byte is 0 (OR-accumulated: no early exit on the first non-zero byte). */
function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  // Index loop: never the (pollutable) Uint8Array.prototype[Symbol.iterator].
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i] as number;
  return acc === 0;
}

/**
 * Private copy of exactly `length` bytes in its own (unpooled) allocation; a string must be
 * canonical unpadded base64url. The length is checked on the copy, never trusted from the
 * caller's object. A `secret` (aes-kw key, X-Wing seed) must not be all zero. The intermediate (possibly pooled) decode or copy is zeroed.
 */
function keyBytes(value: unknown, length: number, secret = false): Buffer {
  let temp: Uint8Array | undefined;
  if (typeof value === 'string') temp = decodeCanonical(value, length);
  else {
    try {
      // new Uint8Array(typedArray) copies by the internal length slot, not an overridable getter.
      // Only a real Uint8Array (Buffer included) gets there: a spoofed array-like would be copied
      // element by element.
      if (isRealUint8Array(value)) temp = new Uint8Array(value);
    } catch {
      return fail();
    }
  }
  if (!temp) return fail();
  try {
    if (temp.length !== length) return fail();
    // An all-zero secret (unset buffer, zeroed too early) is never a real KEK or seed.
    if (secret && isAllZero(temp)) return fail();
    const out = Buffer.alloc(length);
    out.set(temp);
    return out;
  } finally {
    temp.fill(0);
  }
}

interface Resolved {
  readonly kek: ParsedKek;
  readonly current: boolean;
  /** Distinguishes key material for the duplicate check. */
  readonly material: Buffer;
}

/** An own property's value; inherited values read as absent. A throwing getter or trap fails. */
function own(o: object, k: string): unknown {
  try {
    return Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined;
  } catch {
    return fail();
  }
}

function resolveKek(input: unknown): Resolved {
  if (typeof input !== 'object' || input === null) return fail();
  const o = input;
  const id = own(o, 'id');
  const mode = own(o, 'mode');
  const current = own(o, 'current');
  if (typeof id !== 'string' || !ID_RE.test(id)) return fail();
  if (current !== undefined && typeof current !== 'boolean') return fail();
  const isCurrent = current === true;

  if (mode === 'aes-kw') {
    assertKnownKeys(input, AES_KEYS);
    const key = keyBytes(own(o, 'key'), AES_KEY_BYTES, true);
    return { kek: Object.freeze({ id, mode, key }), current: isCurrent, material: key };
  }
  if (mode !== 'xwing') return fail();
  assertAvailable();

  // An own `secretKey: undefined` goes on to the public key variant, where it is an unknown key.
  const secretKey = own(o, 'secretKey');
  if (secretKey !== undefined) {
    assertKnownKeys(input, XWING_SECRET_KEYS);
    const seed = keyBytes(secretKey, XWING_SEED_BYTES, true);
    try {
      const { publicKey, decap } = xwingKeyPair(seed);
      const encap = xwingPublicKey(publicKey);
      return {
        kek: Object.freeze({ id, mode, encap, decap }),
        current: isCurrent,
        material: publicKey,
      };
    } catch {
      return fail(); // never let a raw OpenSSL error escape
    } finally {
      seed.fill(0);
    }
  }
  assertKnownKeys(input, XWING_PUBLIC_KEYS);
  const publicKey = keyBytes(own(o, 'publicKey'), XWING_PUBLIC_KEY_BYTES);
  let encap: XWingEncapKey;
  try {
    encap = xwingPublicKey(publicKey);
  } catch {
    return fail();
  }
  // `decap` is always an own property, so a polluted Object.prototype.decap is never read instead.
  const kek = Object.freeze({ id, mode, encap, decap: undefined });
  return { kek, current: isCurrent, material: publicKey };
}

function sameMaterial(a: Resolved, b: Resolved): boolean {
  if (a.kek.mode !== b.kek.mode || a.material.length !== b.material.length) return false;
  // aes-kw material is secret; xwing material is public, but one compare is simpler.
  return crypto.timingSafeEqual(a.material, b.material);
}

/**
 * Validates `keks` and builds the keyring. Fails closed with one constant message
 * (never key material, ids or values); unknown own string/symbol keys are rejected.
 */
export function parseKeyring(keks: unknown): Keyring {
  // Array.from visits holes (as undefined), so a sparse array fails like any bad entry. The copy
  // is taken first (no mapper) so a throwing Proxy trap or index getter gives the constant
  // message, while resolveKek's own errors (e.g. availability) still propagate.
  let entries: unknown[];
  try {
    // Inside the try: Array.isArray throws on a revoked Proxy.
    if (!Array.isArray(keks)) return fail();
    // Checked before the copy, so a huge (sparse) length is never walked; a Proxy that lies
    // about it is caught by the check on the copy below.
    if ((keks as unknown[]).length > MAX_KEKS) return fail();
    entries = Array.from(keks as unknown[]);
    // A hole reads through to a polluted Object.prototype[0]: every entry has to be an own one.
    if (!entries.every((_, i) => Object.hasOwn(keks, i))) return fail();
  } catch {
    return fail();
  }
  if (entries.length === 0 || entries.length > MAX_KEKS) return fail();
  // Array.from (not .map): species / Array.prototype.constructor pollution cannot redirect it.
  const resolved = Array.from(entries, resolveKek);
  const byId = new Map<string, ParsedKek>();
  for (const r of resolved) {
    if (byId.has(r.kek.id)) return fail();
    byId.set(r.kek.id, r.kek);
  }
  for (let i = 0; i < resolved.length; i++) {
    for (let j = i + 1; j < resolved.length; j++) {
      if (sameMaterial(resolved[i] as Resolved, resolved[j] as Resolved)) return fail();
    }
  }
  // A plain loop, not .filter: species / Array.prototype.constructor pollution cannot fake the count.
  let current: ParsedKek | undefined;
  let count = 0;
  for (const r of resolved) {
    if (!r.current) continue;
    count++;
    current = r.kek;
  }
  if (count !== 1) return fail();
  return Object.freeze({ current: current as ParsedKek, byId });
}

/** Fresh random KEK material as base64url strings, ready for `createEnvelope`. */
export function generateKek(mode: 'aes-kw'): {
  /** Base64url AES-256 key (32 bytes). */
  key: string;
};
export function generateKek(mode: 'xwing'): {
  /** Base64url X-Wing secret key (the 32-byte seed). Keep it secret. */
  secretKey: string;
  /** Base64url X-Wing public key (1216 bytes). Seal-only. */
  publicKey: string;
};
export function generateKek(mode: 'aes-kw' | 'xwing'):
  | {
      /** Base64url AES-256 key (32 bytes). */
      key: string;
    }
  | {
      /** Base64url X-Wing secret key (the 32-byte seed). Keep it secret. */
      secretKey: string;
      /** Base64url X-Wing public key (1216 bytes). Seal-only. */
      publicKey: string;
    };
export function generateKek(mode: 'aes-kw' | 'xwing'): unknown {
  if (mode === 'aes-kw') {
    const key = crypto.randomBytes(AES_KEY_BYTES);
    try {
      return { key: key.toString('base64url') };
    } finally {
      key.fill(0);
    }
  }
  if (mode !== 'xwing') return fail();
  assertAvailable();
  const seed = crypto.randomBytes(XWING_SEED_BYTES);
  try {
    const { publicKey } = xwingKeyPair(seed);
    return { secretKey: seed.toString('base64url'), publicKey: publicKey.toString('base64url') };
  } finally {
    seed.fill(0);
  }
}
