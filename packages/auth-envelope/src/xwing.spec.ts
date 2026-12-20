import crypto, { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { XWING_VECTORS } from './__fixtures__/xwing-vectors';
import {
  xwingDecaps,
  xwingEncaps,
  xwingKeyPair,
  xwingPublicKey,
  type XWingDecapKey,
  type XWingEncapKey,
} from './xwing';

const hex = (s: string): Buffer => Buffer.from(s, 'hex');

describe('X-Wing (draft-connolly-cfrg-xwing-kem-11)', () => {
  XWING_VECTORS.forEach((v, i) => {
    it(`keygen matches vector ${i + 1} pk`, () => {
      const { publicKey } = xwingKeyPair(hex(v.seed));
      expect(publicKey.length).toBe(1216);
      expect(publicKey.toString('hex')).toBe(v.pk);
    });

    it(`decaps matches vector ${i + 1} ss`, () => {
      const { decap } = xwingKeyPair(hex(v.seed));
      expect(xwingDecaps(decap, hex(v.ct)).toString('hex')).toBe(v.ss);
    });
  });

  it('encaps/decaps round trip', () => {
    const { publicKey, decap } = xwingKeyPair(randomBytes(32));
    const { sharedSecret, ciphertext } = xwingEncaps(xwingPublicKey(publicKey));
    expect(sharedSecret.length).toBe(32);
    expect(ciphertext.length).toBe(1120);
    expect(xwingDecaps(decap, ciphertext).equals(sharedSecret)).toBe(true);
  });

  it('encaps is randomized', () => {
    const pk = xwingPublicKey(xwingKeyPair(randomBytes(32)).publicKey);
    const a = xwingEncaps(pk);
    const b = xwingEncaps(pk);
    expect(a.ciphertext.equals(b.ciphertext)).toBe(false);
    expect(a.sharedSecret.equals(b.sharedSecret)).toBe(false);
  });

  it('decaps with a different seed gives a different ss', () => {
    const { publicKey } = xwingKeyPair(randomBytes(32));
    const other = xwingKeyPair(randomBytes(32)).decap;
    const { sharedSecret, ciphertext } = xwingEncaps(xwingPublicKey(publicKey));
    // ML-KEM implicit rejection: no throw, just an unrelated secret.
    const ss = xwingDecaps(other, ciphertext);
    expect(ss.length).toBe(32);
    expect(ss.equals(sharedSecret)).toBe(false);
  });

  it('rejects seed of 31 bytes', () => {
    expect(() => xwingKeyPair(new Uint8Array(31))).toThrow(
      new RangeError('X-Wing seed must be 32 bytes'),
    );
  });

  it('public key of 1215 bytes', () => {
    expect(() => xwingPublicKey(new Uint8Array(1215))).toThrow(
      new RangeError('X-Wing public key must be 1216 bytes'),
    );
  });

  it('ciphertext of 1119 bytes', () => {
    const { decap } = xwingKeyPair(randomBytes(32));
    expect(() => xwingDecaps(decap, new Uint8Array(1119))).toThrow(
      new RangeError('X-Wing ciphertext must be 1120 bytes'),
    );
  });

  it('rejects a non-Uint8Array input with the same constant message', () => {
    expect(() => xwingKeyPair('x'.repeat(32) as unknown as Uint8Array)).toThrow(
      new RangeError('X-Wing seed must be 32 bytes'),
    );
  });

  it('rejects a public key whose ML-KEM part is not a valid encapsulation key', () => {
    // FIPS 203 modulus check: coefficients >= q (all 0xff) are refused on import.
    const bad = Buffer.alloc(1216, 0xff);
    expect(() => xwingPublicKey(bad)).toThrow(new RangeError('invalid X-Wing public key'));
  });

  it('rejects a public key whose X25519 part is a low-order point', () => {
    const pk = Buffer.from(xwingKeyPair(randomBytes(32)).publicKey);
    pk.fill(0, 1184); // all-zero u-coordinate: ECDH output would be zero
    expect(() => xwingPublicKey(pk)).toThrow(new RangeError('invalid X-Wing public key'));
  });

  it('rejects a non-canonical X25519 part: top bit of the last byte set', () => {
    const pk = Buffer.from(xwingKeyPair(randomBytes(32)).publicKey);
    expect(() => xwingPublicKey(pk)).not.toThrow();
    pk[1215] = (pk[1215] as number) ^ 0x80;
    expect(() => xwingPublicKey(pk)).toThrow(new RangeError('invalid X-Wing public key'));
  });

  it('rejects a non-canonical X25519 part: u >= 2^255 - 19', () => {
    const p = (1n << 255n) - 19n;
    // p + 9 reduces to the base point (not low order), so only the range check can refuse it;
    // p itself reduces to 0. Both encode below 2^255 (top bit clear).
    for (const u of [p, p + 9n, (1n << 255n) - 1n]) {
      const pk = Buffer.from(xwingKeyPair(randomBytes(32)).publicKey);
      const le = Buffer.from(u.toString(16).padStart(64, '0'), 'hex').reverse();
      le.copy(pk, 1184);
      expect(() => xwingPublicKey(pk)).toThrow(new RangeError('invalid X-Wing public key'));
    }
  });

  it('decaps of a ciphertext with a low-order X25519 part throws a constant RangeError', () => {
    const { publicKey, decap } = xwingKeyPair(randomBytes(32));
    const ct = Buffer.from(xwingEncaps(xwingPublicKey(publicKey)).ciphertext);
    ct.fill(0, 1088);
    expect(() => xwingDecaps(decap, ct)).toThrow(new RangeError('invalid X-Wing ciphertext'));
  });

  it('public key round-trips through xwingPublicKey', () => {
    const { publicKey, decap } = xwingKeyPair(randomBytes(32));
    const { sharedSecret, ciphertext } = xwingEncaps(xwingPublicKey(Uint8Array.from(publicKey)));
    expect(xwingDecaps(decap, ciphertext).equals(sharedSecret)).toBe(true);
  });
});

describe('xwingEncaps zeroes secrets on failure', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Spies crypto.encapsulate and returns the ML-KEM shared secrets it handed out. */
  function captureSsM(): Buffer[] {
    const real = crypto.encapsulate.bind(crypto);
    const seen: Buffer[] = [];
    vi.spyOn(crypto, 'encapsulate').mockImplementation(((key: crypto.KeyObject) => {
      const out = real(key) as { sharedKey: Buffer; ciphertext: Buffer };
      seen.push(out.sharedKey);
      return out;
    }) as typeof crypto.encapsulate);
    return seen;
  }

  const encapKey = () => xwingPublicKey(xwingKeyPair(randomBytes(32)).publicKey);

  it('zeroes ssM when the ephemeral X25519 keygen throws', () => {
    const pk = encapKey();
    const seen = captureSsM();
    vi.spyOn(crypto, 'generateKeyPairSync').mockImplementation(() => {
      throw new Error('boom');
    });
    expect(() => xwingEncaps(pk)).toThrow('boom');
    expect(seen).toHaveLength(1);
    expect((seen[0] as Buffer).every((b) => b === 0)).toBe(true);
  });

  it('zeroes ssM when the X25519 diffieHellman throws', () => {
    const pk = encapKey();
    const seen = captureSsM();
    vi.spyOn(crypto, 'diffieHellman').mockImplementation(() => {
      throw new Error('boom');
    });
    expect(() => xwingEncaps(pk)).toThrow('boom');
    expect(seen).toHaveLength(1);
    expect((seen[0] as Buffer).every((b) => b === 0)).toBe(true);
  });
});

describe('X-Wing key types', () => {
  it('encap and decap keys are not interchangeable (checked by tsc)', () => {
    const { publicKey, decap } = xwingKeyPair(randomBytes(32));
    const encap = xwingPublicKey(publicKey);
    // @ts-expect-error -- a decapsulation key is not an encapsulation key
    const asEncap: XWingEncapKey = decap;
    // @ts-expect-error -- an encapsulation key is not a decapsulation key
    const asDecap: XWingDecapKey = encap;
    // Never called: only the argument types are checked.
    const misuse = (): unknown[] => [
      // @ts-expect-error -- xwingEncaps takes an encapsulation key
      xwingEncaps(decap),
      // @ts-expect-error -- xwingDecaps takes a decapsulation key
      xwingDecaps(encap, new Uint8Array(1120)),
      // @ts-expect-error -- a plain structural look-alike is not a key
      xwingEncaps({ mlkem: encap.mlkem, x25519: encap.x25519, pkX: encap.pkX }),
    ];
    expect([asEncap, asDecap, typeof misuse]).toEqual([decap, encap, 'function']);
  });
});
