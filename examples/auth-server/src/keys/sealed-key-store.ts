import { generateKeyPairSync } from 'node:crypto';
import type { Envelope } from '@mik3dev/nestjs-auth/envelope';
import {
  importKey,
  type KeyStore,
  type ManagedKey,
  type SigningAlgorithm,
} from '@mik3dev/nestjs-auth';
import type { AuthServerConfig } from '../config.js';

type SealedKey = { kid: string; sealed: string };

export type SealedKeyStoreOptions = {
  /** How long a rotated-out key stays verifiable: max access TTL + clock tolerance. */
  retireAfterMs: number;
  /** Minimum time between two rotations (default 0 = none). The first rotation is always allowed. */
  minRotateIntervalMs?: number;
  now?: () => number;
};

/** A rotation inside the minimum interval: the caller maps it to a constant 429. */
export class RotationTooSoonError extends Error {
  constructor() {
    super('rotation too soon');
    this.name = 'RotationTooSoonError';
  }
}

type Retiring = { key: ManagedKey; retiredAt: number };

/** Opens a sealed Ed25519 PEM, imports it, and zeroes the opened bytes whatever happens. */
async function openKey(
  envelope: Envelope,
  { kid, sealed }: SealedKey,
  status: 'active' | 'next',
): Promise<ManagedKey> {
  const opened = await envelope.open(sealed, `boot:signing-key:${kid}`);
  try {
    // The kid-bound context `boot:signing-key:<kid>` ties the sealed value to its kid. The PEM goes
    // in as bytes, so no string copy of it is left behind.
    const key = await importKey({ privateKey: opened, kid, alg: 'Ed25519', status });
    return Object.freeze(key);
  } catch {
    // Constant message: the library error could echo parser detail about the key.
    throw new Error('invalid sealed signing key');
  } finally {
    opened.fill(0);
  }
}

async function generateNext(): Promise<ManagedKey> {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return Object.freeze(await importKey({ privateKey: pem, alg: 'Ed25519', status: 'next' }));
}

/**
 * KeyStore over sealed boot keys (active + a pre-published next) that rotates in memory.
 * Production would persist rotated keys sealed (e.g. in Postgres); a restart here starts
 * again from the sealed pair.
 */
export class SealedKeyStore implements KeyStore {
  private chain: Promise<unknown> = Promise.resolve();
  private lastRotatedAt: number | undefined;

  private constructor(
    private readonly retireAfterMs: number,
    private readonly minRotateIntervalMs: number,
    private readonly now: () => number,
    private active: ManagedKey,
    private next: ManagedKey,
    private retiring: readonly Retiring[] = [],
  ) {}

  static async open(
    envelope: Envelope,
    sealed: AuthServerConfig['sealedSigningKeys'],
    options: SealedKeyStoreOptions,
  ): Promise<SealedKeyStore> {
    const { retireAfterMs } = options;
    if (!Number.isFinite(retireAfterMs) || retireAfterMs <= 0) {
      throw new Error('invalid retireAfterMs');
    }
    const active = await openKey(envelope, sealed.active, 'active');
    const next = await openKey(envelope, sealed.next, 'next');
    if (active.kid === next.kid || active.publicJwk.x === next.publicJwk.x) {
      throw new Error('invalid sealed signing key');
    }
    const { minRotateIntervalMs = 0 } = options;
    if (!Number.isFinite(minRotateIntervalMs) || minRotateIntervalMs < 0) {
      throw new Error('invalid minRotateIntervalMs');
    }
    return new SealedKeyStore(retireAfterMs, minRotateIntervalMs, options.now ?? Date.now, active, next);
  }

  async getActiveSigningKey(alg?: SigningAlgorithm): Promise<ManagedKey> {
    // This store has Ed25519 keys only: refuse, never answer with a key of another algorithm.
    if (alg !== undefined && alg !== this.active.alg) throw new Error('no active signing key');
    return this.active;
  }

  private prune(): void {
    const t = this.now();
    this.retiring = this.retiring.filter(r => t < r.retiredAt + this.retireAfterMs);
  }

  async getVerificationKeys(): Promise<ManagedKey[]> {
    this.prune();
    return [this.active, this.next, ...this.retiring.map(r => r.key)];
  }

  /** Rotations run one at a time (a failed one does not block the next). */
  rotate(): Promise<ManagedKey> {
    return this.serialized(() => this.doRotate());
  }

  /** Rotates and reports the resulting active / next kids, captured inside the serialized chain. */
  rotateAndDescribe(): Promise<{ active: string; next: string }> {
    return this.serialized(async () => ({ active: (await this.doRotate()).kid, next: this.next.kid }));
  }

  private serialized<T>(task: () => Promise<T>): Promise<T> {
    const run = this.chain.then(task);
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async doRotate(): Promise<ManagedKey> {
    // Runs inside the serialized chain, so concurrent calls see each other's timestamp.
    if (this.lastRotatedAt !== undefined && this.now() - this.lastRotatedAt < this.minRotateIntervalMs) {
      throw new RotationTooSoonError();
    }
    // Generate first: on failure the store is untouched.
    const newNext = await generateNext();
    const retired: Retiring = {
      key: Object.freeze({ ...this.active, status: 'retiring', privateKey: undefined }),
      retiredAt: this.now(),
    };
    const promoted = Object.freeze({ ...this.next, status: 'active' as const });
    this.active = promoted;
    this.next = newNext;
    this.retiring = [retired, ...this.retiring];
    this.lastRotatedAt = retired.retiredAt;
    this.prune();
    return promoted;
  }
}
