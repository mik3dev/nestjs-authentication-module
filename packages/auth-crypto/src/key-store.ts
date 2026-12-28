import { generateKeyPair } from 'node:crypto';
import { promisify } from 'node:util';
import {
  ALGORITHM_SPECS,
  DEFAULT_ALGORITHM,
  isSigningAlgorithm,
  RECOMMENDED_RSA_MODULUS_LENGTH,
  type KeyStatus,
  type SigningAlgorithm,
} from './algorithms';
import { KeyError } from './errors';
import { assertKnownOptions } from './known-options';
import { assertMlDsaSupported } from './ml-dsa';
import { assertDistinctKeys, importKey, type KeyInput, type ManagedKey } from './keys';

/** Source of the signing key and of the keys a verifier must accept and a JWKS must publish. */
export interface KeyStore {
  /** The key that signs new tokens: status 'active', always has a privateKey. */
  getActiveSigningKey(): Promise<ManagedKey>;
  /**
   * Keys a verifier must accept and the JWKS must publish: next + active + unexpired retiring.
   * Order: active, next, then retiring (newest first).
   *
   * An error, or an empty list, means that the keys cannot be read: no token can be checked, and the
   * guards answer 503.
   *
   * Called on every verification and every JWKS request, so a custom store must make it cheap
   * and cached (for example memoised with a short TTL), not a network or KMS call per request.
   */
  getVerificationKeys(): Promise<ManagedKey[]>;
  /** Promotes the next key to active and returns it. Optional: static stores do not rotate. */
  rotate?(): Promise<ManagedKey>;
}

const STATUS_ORDER: Readonly<Record<KeyStatus, number>> = { active: 0, next: 1, retiring: 2 };

/**
 * Immutable copy with a new status; the original object is never mutated.
 * A retiring key only verifies, so it never keeps its privateKey.
 */
function withStatus(key: ManagedKey, status: KeyStatus): ManagedKey {
  return Object.freeze({ ...key, status, ...(status === 'retiring' && { privateKey: undefined }) });
}

/** Keys fixed at boot from configuration. Exactly one is active. */
export class StaticKeyStore implements KeyStore {
  private constructor(
    private readonly active: ManagedKey,
    private readonly all: readonly ManagedKey[],
  ) {}

  /**
   * Imports the keys and returns the store. Throws `KeyError` unless there is at least one key,
   * exactly one is `active` and it has a `privateKey`, and no kid or key material repeats.
   */
  static async create(inputs: KeyInput[]): Promise<StaticKeyStore> {
    if (!Array.isArray(inputs) || inputs.length === 0) {
      throw new KeyError('at least one key is required');
    }
    const keys: ManagedKey[] = [];
    for (const input of inputs) {
      const key = await importKey(input);
      keys.push(key.status === 'retiring' ? withStatus(key, 'retiring') : Object.freeze(key));
    }

    assertDistinctKeys(keys);

    const actives = keys.filter(k => k.status === 'active');
    if (actives.length !== 1) {
      throw new KeyError(`exactly one active key is required, found ${actives.length}`);
    }
    const [active] = actives;
    if (active.privateKey === undefined) {
      throw new KeyError('the active key requires a privateKey to sign');
    }

    const sorted = [...keys].sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);
    return new StaticKeyStore(active, Object.freeze(sorted));
  }

  async getActiveSigningKey(): Promise<ManagedKey> {
    return this.active;
  }

  async getVerificationKeys(): Promise<ManagedKey[]> {
    return [...this.all];
  }
}

/** Options for `MemoryKeyStore.generate`. */
export interface MemoryKeyStoreOptions {
  /** Default Ed25519. */
  alg?: SigningAlgorithm;
  /** How long a rotated-out key stays verifiable. Must be a finite number > 0. */
  gracePeriodMs: number;
  /** Clock, injectable for tests. Default `Date.now`. */
  now?: () => number;
}

/** The type makes a missing or extra name a compile error. */
const MEMORY_KEY_STORE_OPTIONS: Record<keyof MemoryKeyStoreOptions, true> = {
  alg: true,
  gracePeriodMs: true,
  now: true,
};

interface RetiringEntry {
  readonly key: ManagedKey;
  readonly retiredAt: number;
}

// promisify's overload resolution cannot express the PEM-encoded result type.
const generateKeyPairAsync = promisify(generateKeyPair) as unknown as (
  type: 'ed25519' | 'ec' | 'rsa' | 'ml-dsa-65',
  options: object,
) => Promise<{ privateKey: string }>;

async function generatePrivatePem(alg: SigningAlgorithm): Promise<string> {
  const spec = ALGORITHM_SPECS[alg];
  const encoding = { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } } as const;
  let privateKey: string;
  if (spec.keyType === 'ed25519') {
    ({ privateKey } = await generateKeyPairAsync('ed25519', encoding));
  } else if (spec.keyType === 'ml-dsa-65') {
    assertMlDsaSupported();
    ({ privateKey } = await generateKeyPairAsync('ml-dsa-65', encoding));
  } else if (spec.keyType === 'ec') {
    ({ privateKey } = await generateKeyPairAsync('ec', {
      namedCurve: spec.curve as string,
      ...encoding,
    }));
  } else {
    ({ privateKey } = await generateKeyPairAsync('rsa', {
      modulusLength: RECOMMENDED_RSA_MODULUS_LENGTH,
      ...encoding,
    }));
  }
  return privateKey;
}

/**
 * Generates keys at boot and rotates them in memory.
 *
 * Rotation is zero-downtime: a `next` key is published in the verification set before it
 * signs, so a verifier holding a slightly stale JWKS already knows the new active kid.
 */
// ponytail: in-memory keys are lost on restart and not shared across instances; use
// StaticKeyStore or a KMS adapter in production.
export class MemoryKeyStore implements KeyStore {
  private rotationChain: Promise<void> = Promise.resolve();

  private constructor(
    private readonly alg: SigningAlgorithm,
    private readonly gracePeriodMs: number,
    private readonly now: () => number,
    private active: ManagedKey,
    private next: ManagedKey,
    private retiring: readonly RetiringEntry[],
  ) {}

  /**
   * Generates the first `active` and `next` keys and returns the store.
   * Throws `KeyError` when `gracePeriodMs` is not a finite number greater than 0, and for an
   * unknown option.
   */
  static async generate(options: MemoryKeyStoreOptions): Promise<MemoryKeyStore> {
    assertKnownOptions(options, MEMORY_KEY_STORE_OPTIONS);
    const { gracePeriodMs } = options;
    if (
      typeof gracePeriodMs !== 'number' ||
      !Number.isFinite(gracePeriodMs) ||
      gracePeriodMs <= 0
    ) {
      throw new KeyError('gracePeriodMs must be a finite number greater than 0');
    }
    const alg = options.alg ?? DEFAULT_ALGORITHM;
    if (!isSigningAlgorithm(alg)) throw new KeyError('alg is not an allowed signing algorithm');

    const active = await MemoryKeyStore.newKey(alg, 'active');
    const next = await MemoryKeyStore.newKey(alg, 'next');
    return new MemoryKeyStore(alg, gracePeriodMs, options.now ?? Date.now, active, next, []);
  }

  private static async newKey(alg: SigningAlgorithm, status: KeyStatus): Promise<ManagedKey> {
    const privateKey = await generatePrivatePem(alg);
    return Object.freeze(await importKey({ privateKey, alg, status }));
  }

  private pruneExpired(): void {
    const t = this.now();
    this.retiring = this.retiring.filter(r => t < r.retiredAt + this.gracePeriodMs);
  }

  async getActiveSigningKey(): Promise<ManagedKey> {
    return this.active;
  }

  async getVerificationKeys(): Promise<ManagedKey[]> {
    this.pruneExpired();
    // retiring is stored newest first
    return [this.active, this.next, ...this.retiring.map(r => r.key)];
  }

  /** Rotations run one at a time: a key must be published as `next` before it can be promoted. */
  rotate(): Promise<ManagedKey> {
    const run = this.rotationChain.then(() => this.doRotate());
    // Keep the chain alive after a failed rotation.
    this.rotationChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async doRotate(): Promise<ManagedKey> {
    // Generate first: if it fails, the store is left untouched.
    const newNext = await MemoryKeyStore.newKey(this.alg, 'next');
    const retiredAt = this.now();
    const promoted = withStatus(this.next, 'active');
    const retired: RetiringEntry = { key: withStatus(this.active, 'retiring'), retiredAt };
    this.active = promoted;
    this.next = newNext;
    this.retiring = [retired, ...this.retiring];
    this.pruneExpired();
    return promoted;
  }
}
