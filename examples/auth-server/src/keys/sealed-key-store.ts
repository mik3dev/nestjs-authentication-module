import { generateKeyPairSync } from 'node:crypto';
import type { Envelope } from '@mik3dev/nestjs-auth/envelope';
import { importKey, type KeyStore, type ManagedKey } from '@mik3dev/nestjs-auth';
import type { AuthServerConfig } from '../config.js';

type SealedKey = { kid: string; sealed: string };

export type SealedKeyStoreOptions = {
  /** How long a rotated-out key stays verifiable: max access TTL + clock tolerance. */
  retireAfterMs: number;
  now?: () => number;
};

type Retiring = { key: ManagedKey; retiredAt: number };

/** Opens a sealed Ed25519 PEM, imports it, and zeroes the opened bytes whatever happens. */
async function openKey(
  envelope: Envelope,
  { kid, sealed }: SealedKey,
  status: 'active' | 'next',
): Promise<ManagedKey> {
  const opened = await envelope.open(sealed, `boot:signing-key:${kid}`);
  try {
    // The kid-bound context `boot:signing-key:<kid>` ties the sealed value to its kid; the PEM
    // string copy below cannot be zeroed (only the opened bytes are).
    const key = await importKey({ privateKey: opened.toString('utf8'), kid, alg: 'Ed25519', status });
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

  private constructor(
    private readonly retireAfterMs: number,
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
    return new SealedKeyStore(retireAfterMs, options.now ?? Date.now, active, next);
  }

  async getActiveSigningKey(): Promise<ManagedKey> {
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
    const run = this.chain.then(() => this.doRotate());
    this.chain = run.catch(() => undefined);
    return run;
  }

  /** Rotates and reports the resulting active / next kids, captured inside the serialized chain. */
  async rotateAndDescribe(): Promise<{ active: string; next: string }> {
    const run = this.chain.then(async () => {
      const active = await this.doRotate();
      return { active: active.kid, next: this.next.kid };
    });
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async doRotate(): Promise<ManagedKey> {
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
    this.prune();
    return promoted;
  }
}
