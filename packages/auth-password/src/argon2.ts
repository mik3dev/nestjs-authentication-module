import crypto from 'node:crypto';

export interface Argon2Params {
  message: Buffer;
  nonce: Buffer;
  memory: number;
  passes: number;
  parallelism: number;
  tagLength: number;
}

const NODE_ERROR = '@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)';

/** Throws when the runtime has no native `crypto.argon2` (Node < 24.7.0). */
export function assertArgon2Available(): void {
  if (typeof (crypto as { argon2?: unknown }).argon2 !== 'function') {
    throw new Error(NODE_ERROR);
  }
}

/** argon2id via the async (threadpool) native API; never the sync variant. */
export function runArgon2(p: Argon2Params): Promise<Buffer> {
  assertArgon2Available();
  return new Promise<Buffer>((resolve, reject) => {
    // Null prototype: Node reads optional parameters (`secret`, `associatedData`) with plain
    // property access, so a polluted Object.prototype.secret would silently change every hash.
    const parameters = Object.assign(Object.create(null) as Record<string, unknown>, {
      message: p.message,
      nonce: p.nonce,
      memory: p.memory,
      passes: p.passes,
      parallelism: p.parallelism,
      tagLength: p.tagLength,
    }) as unknown as crypto.Argon2Parameters;
    crypto.argon2(
      'argon2id',
      parameters,
      (err, key) => (err ? reject(err) : resolve(key)),
    );
  });
}
