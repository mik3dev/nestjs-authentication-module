import { createPrivateKey, createPublicKey, type JsonWebKey, type KeyObject } from 'node:crypto';
import { isUint8Array } from 'node:util/types';
import { calculateJwkThumbprint } from 'jose';
import {
  ALGORITHM_SPECS,
  inferAlgorithm,
  isSigningAlgorithm,
  KEY_STATUSES,
  MIN_RSA_MODULUS_LENGTH,
  MIN_RSA_PUBLIC_EXPONENT,
  RECOMMENDED_RSA_MODULUS_LENGTH,
  type KeyStatus,
  type SigningAlgorithm,
} from './algorithms';
import { KeyError } from './errors';
import { assertKnownOptions } from './known-options';
import { PRIVATE_MEMBERS, PUBLIC_MEMBERS } from './jwk-members';
import { assertMlDsaSupported } from './ml-dsa';

/**
 * A key as configured: a private and/or public key (PEM or JWK JSON string) plus optional metadata.
 */
export interface KeyInput {
  /**
   * PEM (PKCS#8) or JWK JSON string, or the bytes of a PEM. Bytes are read in place, without a string
   * copy, and are not changed: zero them once `importKey` (or the key store's `create`) has settled.
   */
  privateKey?: string | Uint8Array;
  /** PEM (SPKI) or JWK JSON string. */
  publicKey?: string;
  /**
   * Key id. Default: the JWK input's own `kid` when it is a string, else the RFC 7638 thumbprint.
   * A non-empty string of at most 256 characters.
   */
  kid?: string;
  /**
   * Inferred from the key when omitted (RS256 for every RSA key). A JWK that has an `alg` of its own
   * must have this one.
   */
  alg?: SigningAlgorithm;
  /** Default 'active'. */
  status?: KeyStatus;
}

/**
 * A public JWK as published in a JWKS: public members only, always with `kid`, `alg` and `use: 'sig'`.
 */
export interface PublicJwk {
  /** JWK key type. */
  kty: string;
  /** Key id. */
  kid: string;
  /** Signing algorithm. */
  alg: SigningAlgorithm;
  /** Always `'sig'`. */
  use: 'sig';
  /** Curve (EC and OKP keys). */
  crv?: string;
  /** Public x coordinate or key (base64url). */
  x?: string;
  /** Public y coordinate (EC keys, base64url). */
  y?: string;
  /** RSA modulus (base64url). */
  n?: string;
  /** RSA public exponent (base64url). */
  e?: string;
  /** ML-DSA public key (JWK kty AKP). */
  pub?: string;
}

/** A validated key with its identity and lifecycle state. */
export interface ManagedKey {
  /** Key id: the RFC 7638 thumbprint unless one was configured. */
  readonly kid: string;
  /** Signing algorithm this key is bound to. */
  readonly alg: SigningAlgorithm;
  /** Lifecycle state (`next`, `active` or `retiring`). */
  readonly status: KeyStatus;
  /** Key used to verify signatures. */
  readonly publicKey: KeyObject;
  /**
   * Key used to sign. Absent for a verify-only key. `importKey` drops it for a `retiring` key; a store
   * that retires a key by itself has to drop it too.
   */
  readonly privateKey?: KeyObject;
  /** Public JWK of this key, as published in the JWKS. */
  readonly publicJwk: Readonly<PublicJwk>;
  /** Non-fatal findings about the key, for example an RSA modulus below the recommended size. */
  readonly warnings: readonly string[];
}

type Field = 'privateKey' | 'publicKey';
const MAX_KID_LENGTH = 256;

function validateKid(kid: unknown): string {
  if (typeof kid !== 'string' || kid === '' || kid.length > MAX_KID_LENGTH) {
    throw new KeyError(`kid must be a non-empty string of at most ${MAX_KID_LENGTH} characters`);
  }
  return kid;
}

/** The members of a JWK JSON string; none for a PEM or invalid JSON. Never throws. */
function jwkMembers(value: string | Uint8Array | undefined): Record<string, unknown> {
  if (typeof value !== 'string' || !value.trimStart().startsWith('{')) return {};
  try {
    return JSON.parse(value) as Record<string, unknown>;
  } catch {
    return {}; // reported as invalid by parseKey
  }
}

/** The `kid` member of a JWK JSON string, when it is a string. */
function jwkKid(value: string | Uint8Array | undefined): string | undefined {
  const { kid } = jwkMembers(value);
  return typeof kid === 'string' ? kid : undefined;
}

/**
 * A JWK that says what it is for is only used for that: an encryption key, or a key of another
 * algorithm, must not become a signing key here. `EdDSA` is the older name of `Ed25519`.
 */
function assertJwkMetadata(
  field: Field,
  input: KeyInput,
  alg: SigningAlgorithm,
): void {
  const jwk = jwkMembers(input[field]);
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    throw new KeyError(`use of the ${field} JWK must be sig`);
  }
  const operation = field === 'privateKey' ? 'sign' : 'verify';
  const { key_ops: keyOps } = jwk;
  if (keyOps !== undefined && !(Array.isArray(keyOps) && keyOps.includes(operation))) {
    throw new KeyError(`key_ops of the ${field} JWK must include ${operation}`);
  }
  const sameAlg = jwk.alg === alg || (jwk.alg === 'EdDSA' && alg === 'Ed25519');
  if (jwk.alg !== undefined && !sameAlg) {
    throw new KeyError(
      input.alg === undefined
        ? `alg of the ${field} JWK is not ${alg}, the default for this key; set the alg option, or remove alg from the JWK`
        : `alg of the ${field} JWK does not match alg ${alg}`,
    );
  }
}

/** ML-DSA is requested explicitly (alg) or by an AKP JWK input. */
function requiresMlDsa(input: KeyInput): boolean {
  return (
    input.alg === 'ML-DSA-65' ||
    jwkMembers(input.privateKey).kty === 'AKP' ||
    jwkMembers(input.publicKey).kty === 'AKP'
  );
}

/** A resource server's publicKey must never hold private material (PEM or JWK). */
function assertNoPrivateMaterial(field: Field, value: string): void {
  const fail = () => {
    throw new KeyError(`${field} must be a public key; it contains private key material`);
  };
  if (value.includes('PRIVATE KEY')) fail();
  if (value.trimStart().startsWith('{')) {
    let jwk: unknown;
    try {
      jwk = JSON.parse(value);
    } catch {
      return; // reported as invalid by the import below
    }
    if (typeof jwk === 'object' && jwk !== null && PRIVATE_MEMBERS.some(m => m in jwk)) fail();
  }
}

/** PEM only: a JWK would have to become a string to be parsed. */
function parsePrivateBytes(value: Uint8Array): KeyObject {
  const key = Buffer.from(value.buffer, value.byteOffset, value.byteLength); // a view, not a copy
  try {
    return createPrivateKey({ key, format: 'pem' });
  } catch {
    throw new KeyError('privateKey given as bytes must be a PEM private key');
  }
}

function parseKey(field: Field, value: unknown): KeyObject {
  if (field === 'privateKey' && isUint8Array(value)) return parsePrivateBytes(value);
  if (typeof value !== 'string' || value.trim() === '') {
    throw new KeyError(`${field} must be a non-empty PEM or JWK JSON string`);
  }
  if (value.includes('\\n') && !value.includes('\n')) {
    throw new KeyError(
      `${field} contains literal "\\n" sequences; replace them with real newlines`,
    );
  }
  if (field === 'publicKey') assertNoPrivateMaterial(field, value);
  const create = field === 'privateKey' ? createPrivateKey : createPublicKey;
  try {
    if (value.trimStart().startsWith('{')) {
      return create({ key: JSON.parse(value) as never, format: 'jwk' });
    }
    return create(value);
  } catch {
    // Never forward the underlying error: it can echo parts of the input.
    throw new KeyError(`${field} is not a valid PEM or JWK key`);
  }
}

const UNSUPPORTED_KEY = 'key type or curve is not supported';

/**
 * A parsed key whose type this Node does not know (OpenSSL >= 3.5 under Node 22 parses ML-DSA
 * but reports no asymmetricKeyType) may be ML-DSA: the gate speaks first, then a fixed error.
 */
function assertKnownKeyType(publicKey: KeyObject): void {
  const type = publicKey.asymmetricKeyType;
  if (type === undefined || type.startsWith('ml-dsa')) assertMlDsaSupported();
  if (type === undefined) throw new KeyError(UNSUPPORTED_KEY);
}

/** Never forwards the underlying error: a fixed KeyError instead. */
function exportPublicJwk(publicKey: KeyObject): JsonWebKey {
  try {
    return publicKey.export({ format: 'jwk' });
  } catch {
    throw new KeyError(UNSUPPORTED_KEY);
  }
}

async function thumbprint(members: Record<string, string>): Promise<string> {
  try {
    return await calculateJwkThumbprint(members as never, 'sha256');
  } catch {
    throw new KeyError(UNSUPPORTED_KEY);
  }
}

function spki(key: KeyObject): Buffer {
  return key.export({ type: 'spki', format: 'der' });
}

function resolveAlg(
  input: KeyInput,
  publicKey: KeyObject,
  curve: string | undefined,
): SigningAlgorithm {
  if (input.alg !== undefined && !isSigningAlgorithm(input.alg)) {
    throw new KeyError('alg is not an allowed signing algorithm');
  }
  const alg = input.alg ?? inferAlgorithm(publicKey.asymmetricKeyType, curve);
  if (alg === undefined) throw new KeyError(UNSUPPORTED_KEY);
  const spec = ALGORITHM_SPECS[alg];
  if (
    publicKey.asymmetricKeyType !== spec.keyType ||
    (spec.curve !== undefined && curve !== spec.curve)
  ) {
    throw new KeyError(`key does not match alg ${alg}`);
  }
  return alg;
}

function checkRsaKey(publicKey: KeyObject): string[] {
  const { modulusLength: bits = 0, publicExponent = 0n } = publicKey.asymmetricKeyDetails ?? {};
  if (bits < MIN_RSA_MODULUS_LENGTH) {
    throw new KeyError(`RSA modulus is ${bits} bits; at least ${MIN_RSA_MODULUS_LENGTH} required`);
  }
  if (publicExponent < MIN_RSA_PUBLIC_EXPONENT || publicExponent % 2n === 0n) {
    throw new KeyError(`RSA public exponent must be odd and at least ${MIN_RSA_PUBLIC_EXPONENT}`);
  }
  return bits < RECOMMENDED_RSA_MODULUS_LENGTH
    ? [`RSA modulus is ${bits} bits; ${RECOMMENDED_RSA_MODULUS_LENGTH} or more is recommended`]
    : [];
}

/** The type makes a missing or extra name a compile error. */
const KEY_FIELDS: Record<keyof KeyInput, true> = {
  privateKey: true,
  publicKey: true,
  kid: true,
  alg: true,
  status: true,
};

/**
 * Parses and validates a PEM or JWK key and returns it as a frozen `ManagedKey`. A `retiring` key only
 * verifies, so its `privateKey` is checked and then dropped.
 *
 * The algorithm is inferred from the key unless `alg` is set, and the `kid` defaults to the RFC 7638
 * thumbprint. Throws `KeyError` for an unsupported, mismatched or too weak key, for a JWK whose own
 * `use`, `key_ops` or `alg` says that it is for something else, and for an unknown field; the message
 * names the field only and never contains key material.
 */
export async function importKey(input: KeyInput): Promise<ManagedKey> {
  assertKnownOptions(input, KEY_FIELDS, 'key field');
  const status = input.status ?? 'active';
  if (!KEY_STATUSES.includes(status))
    throw new KeyError('status must be one of next, active, retiring');
  if (input.privateKey === undefined && input.publicKey === undefined) {
    throw new KeyError('either privateKey or publicKey is required');
  }

  if (requiresMlDsa(input)) assertMlDsaSupported();

  const privateKey =
    input.privateKey === undefined ? undefined : parseKey('privateKey', input.privateKey);
  const publicKey =
    input.publicKey === undefined
      ? createPublicKey(privateKey as KeyObject)
      : parseKey('publicKey', input.publicKey);
  assertKnownKeyType(publicKey);
  if (
    privateKey &&
    input.publicKey !== undefined &&
    !spki(createPublicKey(privateKey)).equals(spki(publicKey))
  ) {
    throw new KeyError('privateKey does not match publicKey');
  }

  const exported = exportPublicJwk(publicKey);
  const alg = resolveAlg(input, publicKey, publicKey.asymmetricKeyDetails?.namedCurve);
  const warnings = ALGORITHM_SPECS[alg].keyType === 'rsa' ? checkRsaKey(publicKey) : [];
  assertJwkMetadata('privateKey', input, alg);
  assertJwkMetadata('publicKey', input, alg);

  const members: Record<string, string> = {};
  for (const m of PUBLIC_MEMBERS) {
    const v = exported[m];
    if (typeof v === 'string') members[m] = v;
  }
  const [privateKid, publicKid] = [jwkKid(input.privateKey), jwkKid(input.publicKey)];
  if (privateKid !== undefined && publicKid !== undefined && privateKid !== publicKid) {
    throw new KeyError('kid of the privateKey JWK does not match kid of the publicKey JWK');
  }
  const explicit = input.kid !== undefined ? input.kid : (privateKid ?? publicKid);
  const kid = explicit !== undefined ? validateKid(explicit) : await thumbprint(members);
  const publicJwk = Object.freeze({ ...members, kid, alg, use: 'sig' } as unknown as PublicJwk);

  return Object.freeze({
    kid,
    alg,
    status,
    publicKey,
    privateKey: status === 'retiring' ? undefined : privateKey,
    publicJwk,
    warnings: Object.freeze(warnings),
  });
}

/**
 * Rejects a key set with two entries under one kid, or one key under two kids (custom kids
 * hide the thumbprint collision). Messages never contain key material.
 *
 * @internal Exported for `@mik3dev/nestjs-auth` only: not covered by semver.
 */
export function assertDistinctKeys(keys: readonly ManagedKey[]): void {
  const kids = new Set<string>();
  const publicKeys = new Set<string>();
  for (const key of keys) {
    if (kids.has(key.kid)) throw new KeyError('duplicate kid: the same key is configured twice');
    kids.add(key.kid);
    const der = spki(key.publicKey).toString('base64');
    if (publicKeys.has(der)) {
      throw new KeyError('duplicate key: the same key is configured under two kids');
    }
    publicKeys.add(der);
  }
}
