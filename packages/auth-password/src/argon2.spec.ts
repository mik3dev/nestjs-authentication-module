import crypto from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { assertArgon2Available, runArgon2 } from './argon2';

const NODE_ERROR = '@mik3dev/auth-password requires Node >= 24.7.0 (crypto.argon2)';

describe('argon2 known answers', () => {
  it('pins the platform with the RFC 9106 section 5.3 vector', async () => {
    const out = await new Promise<Buffer>((resolve, reject) => {
      crypto.argon2(
        'argon2id',
        {
          message: Buffer.alloc(32, 1),
          nonce: Buffer.alloc(16, 2),
          secret: Buffer.alloc(8, 3),
          associatedData: Buffer.alloc(12, 4),
          memory: 32,
          passes: 3,
          parallelism: 4,
          tagLength: 32,
        },
        (err, key) => (err ? reject(err) : resolve(key)),
      );
    });
    expect(out.toString('hex')).toBe(
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    );
  });

  it('matches the argon2 reference vector through runArgon2', async () => {
    const out = await runArgon2({
      message: Buffer.from('password'),
      nonce: Buffer.from('somesalt'),
      memory: 65536,
      passes: 2,
      parallelism: 1,
      tagLength: 32,
    });
    expect(out.toString('base64').replace(/=+$/, '')).toBe(
      'CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc',
    );
  });
});

describe('assertArgon2Available', () => {
  afterEach(() => vi.restoreAllMocks());

  it('does not throw when crypto.argon2 exists', () => {
    expect(() => assertArgon2Available()).not.toThrow();
  });

  it('throws the Node-version error when crypto.argon2 is missing', () => {
    vi.spyOn(crypto as unknown as { argon2: unknown }, 'argon2', 'get').mockReturnValue(undefined);
    expect(() => assertArgon2Available()).toThrow(NODE_ERROR);
  });
});
