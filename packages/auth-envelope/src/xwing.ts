import crypto, { type KeyObject } from 'node:crypto';
import {
  MLKEM_CIPHERTEXT_BYTES,
  MLKEM_PUBLIC_KEY_BYTES,
  X25519_BYTES,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  XWING_SEED_BYTES,
} from './constants';

// X-Wing hybrid KEM (ML-KEM-768 + X25519), draft-connolly-cfrg-xwing-kem-11.

// PKCS#8 seed-only ML-KEM-768 private key: SEQUENCE { 0, AlgId(2.16.840.1.101.3.4.4.2), OCTET STRING { [0] d||z } }.
const MLKEM_PKCS8_PREFIX = Buffer.from('3054020100300b060960864801650304040204428040', 'hex');
const MLKEM_SPKI_PREFIX = Buffer.from('308204b2300b0609608648016503040402038204a100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
// XWingLabel, ASCII "\.//^\".
const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex');

const SEED_ERROR = 'X-Wing seed must be 32 bytes';
const PUBLIC_KEY_ERROR = 'X-Wing public key must be 1216 bytes';
const CIPHERTEXT_ERROR = 'X-Wing ciphertext must be 1120 bytes';
const INVALID_PUBLIC_KEY = 'invalid X-Wing public key';
const INVALID_CIPHERTEXT = 'invalid X-Wing ciphertext';

// Type-only brands (never emitted): the two key types are structurally identical otherwise.
declare const ENCAP_BRAND: unique symbol;
declare const DECAP_BRAND: unique symbol;

/** Opaque X-Wing encapsulation (public) key; only `xwingPublicKey` makes one. */
export interface XWingEncapKey {
  readonly [ENCAP_BRAND]: true;
  readonly mlkem: KeyObject;
  readonly x25519: KeyObject;
  readonly pkX: Buffer;
}

/** Opaque X-Wing decapsulation (private) key, expanded from the seed by `xwingKeyPair`. */
export interface XWingDecapKey {
  readonly [DECAP_BRAND]: true;
  readonly mlkem: KeyObject;
  readonly x25519: KeyObject;
  readonly pkX: Buffer;
}

export interface XWingKeyPair {
  readonly publicKey: Buffer;
  readonly decap: XWingDecapKey;
}

export interface XWingEncapsulation {
  readonly sharedSecret: Buffer;
  readonly ciphertext: Buffer;
}

function bytes(input: unknown, length: number, message: string): Buffer {
  if (!(input instanceof Uint8Array) || input.length !== length) throw new RangeError(message);
  return Buffer.from(input.buffer, input.byteOffset, input.length);
}

function rawFromSpki(key: KeyObject, prefix: Buffer, length: number): Buffer {
  const der = key.export({ format: 'der', type: 'spki' });
  /* v8 ignore next 3 -- defensive: Node's SPKI encoding for these key types is fixed */
  if (der.length !== prefix.length + length || !der.subarray(0, prefix.length).equals(prefix)) {
    throw new Error('unexpected SPKI encoding');
  }
  return Buffer.from(der.subarray(prefix.length));
}

function x25519PublicKey(raw: Buffer): KeyObject {
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

function combiner(ssM: Buffer, ssX: Buffer, ctX: Buffer, pkX: Buffer): Buffer {
  return crypto
    .createHash('sha3-256')
    .update(ssM)
    .update(ssX)
    .update(ctX)
    .update(pkX)
    .update(XWING_LABEL)
    .digest();
}

/** Deterministic X-Wing key generation from a 32-byte seed. */
export function xwingKeyPair(seed: Uint8Array): XWingKeyPair {
  const s = bytes(seed, XWING_SEED_BYTES, SEED_ERROR);
  const expanded = crypto.createHash('shake256', { outputLength: 96 }).update(s).digest();
  const mlkemDer = Buffer.concat([MLKEM_PKCS8_PREFIX, expanded.subarray(0, 64)]);
  const x25519Der = Buffer.concat([X25519_PKCS8_PREFIX, expanded.subarray(64, 96)]);
  try {
    const mlkem = crypto.createPrivateKey({ key: mlkemDer, format: 'der', type: 'pkcs8' });
    const x25519 = crypto.createPrivateKey({ key: x25519Der, format: 'der', type: 'pkcs8' });
    const pkM = rawFromSpki(
      crypto.createPublicKey(mlkem),
      MLKEM_SPKI_PREFIX,
      MLKEM_PUBLIC_KEY_BYTES,
    );
    const pkX = rawFromSpki(crypto.createPublicKey(x25519), X25519_SPKI_PREFIX, X25519_BYTES);
    return Object.freeze({
      publicKey: Buffer.concat([pkM, pkX]),
      decap: Object.freeze({ mlkem, x25519, pkX }) as XWingDecapKey,
    });
  } finally {
    expanded.fill(0);
    mlkemDer.fill(0);
    x25519Der.fill(0);
  }
}

// 2^255 - 19, the X25519 field prime.
const X25519_P = (1n << 255n) - 19n;

/** RFC 7748 canonical u-coordinate: top bit clear and u < p (little-endian). */
function isCanonicalX25519(raw: Buffer): boolean {
  if (((raw[X25519_BYTES - 1] as number) & 0x80) !== 0) return false;
  const u = BigInt(`0x${Buffer.from(raw).reverse().toString('hex')}`);
  return u < X25519_P;
}

/**
 * Imports a 1216-byte X-Wing public key. The ML-KEM part must pass the FIPS 203 import check;
 * the X25519 part must be canonical (top bit clear, u < 2^255 - 19) and not a low-order point
 * (a trial ECDH is run).
 */
export function xwingPublicKey(publicKey: Uint8Array): XWingEncapKey {
  const pk = bytes(publicKey, XWING_PUBLIC_KEY_BYTES, PUBLIC_KEY_ERROR);
  const pkX = Buffer.from(pk.subarray(MLKEM_PUBLIC_KEY_BYTES));
  if (!isCanonicalX25519(pkX)) throw new RangeError(INVALID_PUBLIC_KEY);
  try {
    const mlkem = crypto.createPublicKey({
      key: Buffer.concat([MLKEM_SPKI_PREFIX, pk.subarray(0, MLKEM_PUBLIC_KEY_BYTES)]),
      format: 'der',
      type: 'spki',
    });
    const x25519 = x25519PublicKey(pkX);
    crypto.diffieHellman({
      privateKey: crypto.generateKeyPairSync('x25519').privateKey,
      publicKey: x25519,
    });
    return Object.freeze({ mlkem, x25519, pkX }) as XWingEncapKey;
  } catch {
    throw new RangeError(INVALID_PUBLIC_KEY);
  }
}

/** Randomized encapsulation: a fresh 32-byte shared secret and its 1120-byte ciphertext. */
export function xwingEncaps(pk: XWingEncapKey): XWingEncapsulation {
  const { sharedKey: ssM, ciphertext: ctM } = crypto.encapsulate(pk.mlkem);
  let ssX: Buffer | undefined;
  // Everything after encapsulate is inside the try: ssM is zeroed even if keygen / ECDH throws.
  try {
    const ephemeral = crypto.generateKeyPairSync('x25519');
    const ctX = rawFromSpki(ephemeral.publicKey, X25519_SPKI_PREFIX, X25519_BYTES);
    ssX = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: pk.x25519 });
    return Object.freeze({
      sharedSecret: combiner(ssM, ssX, ctX, pk.pkX),
      ciphertext: Buffer.concat([ctM, ctX]),
    });
  } finally {
    ssM.fill(0);
    ssX?.fill(0);
  }
}

/**
 * Decapsulation. A wrong key or tampered ML-KEM part gives an unrelated secret (implicit
 * rejection); a low-order X25519 part, which OpenSSL refuses, throws a constant RangeError.
 */
export function xwingDecaps(sk: XWingDecapKey, ciphertext: Uint8Array): Buffer {
  const ct = bytes(ciphertext, XWING_CIPHERTEXT_BYTES, CIPHERTEXT_ERROR);
  const ctX = Buffer.from(ct.subarray(MLKEM_CIPHERTEXT_BYTES));
  let ssM: Buffer | undefined;
  let ssX: Buffer | undefined;
  try {
    ssM = crypto.decapsulate(sk.mlkem, ct.subarray(0, MLKEM_CIPHERTEXT_BYTES));
    ssX = crypto.diffieHellman({ privateKey: sk.x25519, publicKey: x25519PublicKey(ctX) });
    return combiner(ssM, ssX, ctX, sk.pkX);
  } catch {
    throw new RangeError(INVALID_CIPHERTEXT);
  } finally {
    ssM?.fill(0);
    ssX?.fill(0);
  }
}
