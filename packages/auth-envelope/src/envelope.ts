import crypto from 'node:crypto';
import { aesKwUnwrap, aesKwWrap } from './aes-kw';
import { assertAvailable } from './availability';
import {
  AES_KEY_BYTES,
  IV_BYTES,
  MAX_PLAINTEXT_BYTES,
  OPTIONS_ERROR,
  TAG_BYTES,
  XWING_CIPHERTEXT_BYTES,
} from './constants';
import { EnvelopeError } from './errors';
import { aadFor, parse, serialize, type SealedParts } from './format';
import { parseKeyring, type KekInput, type Keyring, type ParsedKek } from './kek';
import { xwingDecaps, xwingEncaps } from './xwing';

/** Options for `createEnvelope`. Unknown keys are rejected. */
export interface EnvelopeOptions {
  /** 1-64 key-encryption keys with unique ids; exactly one is `current` (it seals new values). */
  keks: readonly KekInput[];
}

/**
 * Envelope encryption: AES-256-GCM over a fresh data key per value, wrapped by a KEK (AES-KW or X-Wing).
 */
export interface Envelope {
  /** Encrypts under a fresh DEK wrapped by the current KEK. `context` is bound, not stored. */
  seal(plaintext: Uint8Array | string, context: string): Promise<string>;
  /** Decrypts; every failure is `EnvelopeError('envelope open failed')`. The caller may zero the result. */
  open(sealed: string, context: string): Promise<Buffer>;
  /**
   * True when the value's kid is in the ring, is not the current KEK's, matches the value's
   * mode and can open (aes-kw, or xwing with its secret key). False for a malformed value and
   * for an unknown, seal-only or mode-mismatched kid. Never throws.
   */
  needsRewrap(sealed: string): boolean;
  /** Opens, then seals again under the current KEK with a fresh DEK. */
  rewrap(sealed: string, context: string): Promise<string>;
}

const CONTEXT_ERROR = 'envelope context must be 1-256 printable ASCII characters';
const PLAINTEXT_TYPE_ERROR = 'envelope plaintext must be a well-formed string or a Uint8Array';
const PLAINTEXT_SIZE_ERROR = 'envelope plaintext must be 1-65536 bytes';

const OPTION_KEYS: ReadonlySet<PropertyKey> = new Set(['keks']);
const CONTEXT_RE = /^[\x20-\x7e]{1,256}$/;
const DEK_BYTES = AES_KEY_BYTES;
const HKDF_INFO = Buffer.from('mik3dev/auth-envelope v1 xwing', 'utf8');
const HKDF_SALT = Buffer.alloc(0);

const isValidContext = (context: unknown): context is string =>
  typeof context === 'string' && CONTEXT_RE.test(context);

function resolveOptions(options: unknown): Keyring {
  let keks: unknown;
  try {
    // Inside the try: Array.isArray throws on a revoked Proxy.
    if (typeof options !== 'object' || options === null || Array.isArray(options)) {
      throw new Error(OPTIONS_ERROR);
    }
    if (!Reflect.ownKeys(options).every((k) => OPTION_KEYS.has(k))) throw new Error(OPTIONS_ERROR);
    // Own property only: a polluted Object.prototype.keks is never read.
    keks = Object.hasOwn(options, 'keks') ? (options as { keks?: unknown }).keks : undefined;
  } catch {
    throw new Error(OPTIONS_ERROR); // also a throwing getter or Proxy trap
  }
  return parseKeyring(keks);
}

/** Plaintext bytes; `owned` when this module allocated them (and may zero them). */
function plaintextBytes(plaintext: unknown): { bytes: Buffer; owned: boolean } {
  if (typeof plaintext === 'string') {
    // UTF-8 never has fewer bytes than UTF-16 code units: reject long strings before encoding.
    if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new RangeError(PLAINTEXT_SIZE_ERROR);
    if (!plaintext.isWellFormed()) throw new TypeError(PLAINTEXT_TYPE_ERROR);
    const bytes = Buffer.from(plaintext, 'utf8');
    if (bytes.length === 0 || bytes.length > MAX_PLAINTEXT_BYTES) {
      bytes.fill(0);
      throw new RangeError(PLAINTEXT_SIZE_ERROR);
    }
    return { bytes, owned: true };
  }
  if (plaintext instanceof Uint8Array) {
    if (plaintext.byteLength === 0 || plaintext.byteLength > MAX_PLAINTEXT_BYTES) {
      throw new RangeError(PLAINTEXT_SIZE_ERROR);
    }
    return {
      bytes: Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength),
      owned: false,
    };
  }
  throw new TypeError(PLAINTEXT_TYPE_ERROR);
}

/** X-Wing wrapping key: HKDF-SHA256(ss, salt = empty, info, 32). Zeroes `sharedSecret`. */
function wrappingKey(sharedSecret: Buffer): Buffer {
  try {
    return Buffer.from(crypto.hkdfSync('sha256', sharedSecret, HKDF_SALT, HKDF_INFO, DEK_BYTES));
  } finally {
    sharedSecret.fill(0);
  }
}

function wrapDek(kek: ParsedKek, dek: Buffer): Buffer {
  if (kek.mode === 'aes-kw') return aesKwWrap(kek.key, dek);
  const { sharedSecret, ciphertext } = xwingEncaps(kek.encap);
  const wk = wrappingKey(sharedSecret);
  try {
    return Buffer.concat([ciphertext, aesKwWrap(wk, dek)]);
  } finally {
    wk.fill(0);
  }
}

/** The DEK, or `undefined` when this ring cannot unwrap the value. May throw (caller maps it). */
function unwrapDek(kek: ParsedKek | undefined, parts: SealedParts): Buffer | undefined {
  if (!kek || kek.mode !== parts.mode) return undefined;
  if (kek.mode === 'aes-kw') return aesKwUnwrap(kek.key, parts.wrapped);
  if (!kek.decap) return undefined;
  const ss = xwingDecaps(kek.decap, parts.wrapped.subarray(0, XWING_CIPHERTEXT_BYTES));
  const wk = wrappingKey(ss);
  try {
    return aesKwUnwrap(wk, parts.wrapped.subarray(XWING_CIPHERTEXT_BYTES));
  } finally {
    wk.fill(0);
  }
}

/** True when this entry holds the secret needed to open its values. */
const canOpen = (kek: ParsedKek): boolean => kek.mode === 'aes-kw' || kek.decap !== undefined;

function sealWith(kek: ParsedKek, plaintext: Buffer, context: string): string {
  const dek = crypto.randomBytes(DEK_BYTES);
  try {
    const iv = crypto.randomBytes(IV_BYTES);
    const head = { mode: kek.mode, kid: kek.id, wrapped: wrapDek(kek, dek) };
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(aadFor(head, context));
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    return serialize({ ...head, iv, ct });
  } finally {
    dek.fill(0);
  }
}

function openWith(ring: Keyring, sealed: unknown, context: unknown): Buffer {
  if (!isValidContext(context)) throw new EnvelopeError();
  const parts = parse(sealed);
  if (!parts) throw new EnvelopeError();
  let dek: Buffer | undefined;
  let body: Buffer | undefined;
  try {
    dek = unwrapDek(ring.byId.get(parts.kid), parts);
    if (!dek) throw new EnvelopeError();
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, parts.iv, {
      authTagLength: TAG_BYTES,
    });
    decipher.setAuthTag(parts.ct.subarray(parts.ct.length - TAG_BYTES));
    decipher.setAAD(aadFor(parts, context));
    body = decipher.update(parts.ct.subarray(0, parts.ct.length - TAG_BYTES));
    decipher.final(); // GCM: verifies the tag, emits no bytes
    return body;
  } catch {
    body?.fill(0); // tag failed: never leak unauthenticated plaintext
    throw new EnvelopeError();
  } finally {
    dek?.fill(0);
  }
}

/**
 * Envelope encryption: AES-256-GCM under a fresh per-value DEK, wrapped by the current KEK
 * (`aes-kw` RFC 3394, or hybrid post-quantum `xwing`). Option errors are one constant message.
 */
export function createEnvelope(options: EnvelopeOptions): Envelope {
  assertAvailable();
  const ring = resolveOptions(options);

  const seal = async (plaintext: Uint8Array | string, context: string): Promise<string> => {
    if (!isValidContext(context)) throw new TypeError(CONTEXT_ERROR);
    const { bytes, owned } = plaintextBytes(plaintext);
    try {
      return sealWith(ring.current, bytes, context);
    } finally {
      if (owned) bytes.fill(0);
    }
  };

  const open = async (sealed: string, context: string): Promise<Buffer> =>
    openWith(ring, sealed, context);

  return Object.freeze({
    seal,
    open,
    needsRewrap(sealed: string): boolean {
      const parts = parse(sealed);
      if (!parts || parts.kid === ring.current.id) return false;
      // Only a value this ring can open can be rewrapped here: unknown, seal-only or
      // mode-mismatched kids are false, like garbage.
      const entry = ring.byId.get(parts.kid);
      return entry !== undefined && entry.mode === parts.mode && canOpen(entry);
    },
    async rewrap(sealed: string, context: string): Promise<string> {
      const plaintext = await open(sealed, context);
      try {
        return await seal(plaintext, context);
      } finally {
        plaintext.fill(0);
      }
    },
  });
}
