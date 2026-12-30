import { describe, expect, it, vi } from 'vitest';
import { Module } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  createPasswordHasher,
  PasswordQueueFullError,
  type PasswordHasher,
} from '@mik3dev/auth-password';
import { argon2Supported } from '../__fixtures__/argon2';
import { buildPasswordService } from './options';
import { PasswordService } from './password.service';

const FAST = { memoryKiB: 19456, passes: 2 } as const;
const PASSWORD = 'correct horse battery staple';

/** HIBP range response that never contains the password's suffix (count 0 = not breached). */
const cleanFetch = () =>
  vi.fn<typeof fetch>(async () => new Response('0000000000000000000000000000000000A:1\r\n'));

describe.skipIf(!argon2Supported())('PasswordService', () => {
  it('hash then verify: true for the password, false for another', async () => {
    const service = await buildPasswordService({ hasher: FAST });
    const hash = await service.hash(PASSWORD);
    expect(hash.startsWith('$argon2id$v=19$')).toBe(true);
    expect(await service.verify(hash, PASSWORD)).toBe(true);
    expect(await service.verify(hash, 'wrong password')).toBe(false);
    expect(service.needsRehash(hash)).toBe(false);
    expect(await service.verifyDummy(PASSWORD)).toBe(false);
  });

  it('verifyAndRehash: mismatch is { ok: false }', async () => {
    const service = await buildPasswordService({ hasher: FAST });
    const hash = await service.hash(PASSWORD);
    expect(await service.verifyAndRehash(hash, 'nope')).toEqual({ ok: false });
  });

  it('verifyAndRehash: match on current params is { ok: true } without newHash', async () => {
    const service = await buildPasswordService({ hasher: FAST });
    const hash = await service.hash(PASSWORD);
    const result = await service.verifyAndRehash(hash, PASSWORD);
    expect(result).toEqual({ ok: true });
    expect(Object.hasOwn(result, 'newHash')).toBe(false);
  });

  it('verifyAndRehash: match on weaker params returns a newHash that verifies', async () => {
    const weak = await createPasswordHasher(FAST).hash(PASSWORD);
    const service = await buildPasswordService({ hasher: { memoryKiB: 19456, passes: 3 } });
    const result = await service.verifyAndRehash(weak, PASSWORD);
    expect(result.ok).toBe(true);
    const newHash = (result as { newHash?: string }).newHash;
    expect(typeof newHash).toBe('string');
    expect(newHash).toContain('t=3');
    expect(service.needsRehash(newHash!)).toBe(false);
    expect(await service.verify(newHash!, PASSWORD)).toBe(true);
  });

  it('verifyAndRehash: a queue that is full by the time of the rehash does not fail the login', async () => {
    const weak = await createPasswordHasher(FAST).hash(PASSWORD);
    const strong = createPasswordHasher({ memoryKiB: 19456, passes: 3 });
    const withHash = (hash: PasswordHasher['hash']) =>
      new PasswordService({ ...strong, hash }, {}).verifyAndRehash(weak, PASSWORD);

    // No newHash: the stored hash is upgraded in a later login.
    expect(await withHash(() => Promise.reject(new PasswordQueueFullError()))).toEqual({ ok: true });
    const other = new Error('Memory allocation failed');
    await expect(withHash(() => Promise.reject(other))).rejects.toBe(other);
  });

  it('verifyAndRehash: a queue that is full before the verify is an error, not a wrong password', async () => {
    const service = await buildPasswordService({ hasher: { ...FAST, maxConcurrency: 1, maxQueue: 0 } });
    const hash = await service.hash(PASSWORD);
    const running = service.verify(hash, PASSWORD);
    await expect(service.verifyAndRehash(hash, PASSWORD)).rejects.toBeInstanceOf(PasswordQueueFullError);
    expect(await running).toBe(true);
  });

  it('check: a short password reports too_short, no breach check configured', async () => {
    const service = await buildPasswordService({});
    expect(await service.check('short')).toEqual({ ok: false, problems: ['too_short'] });
    expect(await service.check(PASSWORD)).toEqual({ ok: true, problems: [] });
  });

  it('check: policy options pass through (minLength, forbiddenWords)', async () => {
    const service = await buildPasswordService({
      policy: { minLength: 20, forbiddenWords: ['alice'] },
    });
    expect((await service.check('nineteen characters')).problems).toEqual(['too_short']);
    expect((await service.check('alice-is-my-password')).problems).toEqual([
      'contains_forbidden_word',
    ]);
  });

  it('check: breachCheck omitted or false never calls fetch', async () => {
    const f = cleanFetch();
    const spy = vi.spyOn(globalThis, 'fetch').mockImplementation(f);
    try {
      for (const options of [{}, { breachCheck: false as const }]) {
        const service = await buildPasswordService(options);
        expect(await service.check(PASSWORD)).toEqual({ ok: true, problems: [] });
      }
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('check: breachCheck set uses the HIBP checker with its options', async () => {
    const f = cleanFetch();
    const service = await buildPasswordService({ breachCheck: { fetch: f } });
    expect(await service.check(PASSWORD)).toEqual({ ok: true, problems: [] });
    expect(f).toHaveBeenCalledTimes(1);
    expect(String(f.mock.calls[0]![0])).toMatch(
      /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/,
    );
  });

  it('check: a breached password reports breached', async () => {
    const { createHash } = await import('node:crypto');
    const sha1 = createHash('sha1').update(PASSWORD, 'utf8').digest('hex').toUpperCase();
    const f = vi.fn<typeof fetch>(async () => new Response(`${sha1.slice(5)}:42\r\n`));
    const service = await buildPasswordService({ breachCheck: { fetch: f } });
    expect(await service.check(PASSWORD)).toEqual({ ok: false, problems: ['breached'] });
  });

  it('policy: the limits in force, defaults included, and nothing else', async () => {
    const byDefault = await buildPasswordService({});
    expect(byDefault.policy).toEqual({ minLength: 15, maxLength: 64 });
    expect((await byDefault.check('a'.repeat(15))).ok).toBe(true);
    expect((await byDefault.check('a'.repeat(65))).problems).toEqual(['too_long']);

    const policy = { minLength: 8, maxLength: 100, forbiddenWords: ['acme'] };
    const custom = await buildPasswordService({ policy });
    policy.minLength = 1;
    expect(custom.policy).toEqual({ minLength: 8, maxLength: 100 });
    expect((await buildPasswordService({ policy: { minLength: 8 } })).policy).toEqual({
      minLength: 8,
      maxLength: 64,
    });
  });

  it('policy cannot be changed', async () => {
    const service = await buildPasswordService({});
    expect(() => {
      (service.policy as { minLength: number }).minLength = 1;
    }).toThrow(TypeError);
    expect(service.policy.minLength).toBe(15);
  });

  it('generatePassword / generatePassphrase pass through', async () => {
    const service = await buildPasswordService({});
    expect(service.generatePassword({ length: 24 })).toHaveLength(24);
    expect(service.generatePassphrase({ words: 5, separator: ' ' }).split(' ')).toHaveLength(5);
    expect(service.generatePassword()).toHaveLength(20);
  });

  describe('options', () => {
    it.each([null, undefined, 'x', 42, [], () => ({})])(
      'rejects non-object options (%s)',
      async value => {
        await expect(buildPasswordService(value)).rejects.toThrow(
          /^invalid password module options$/,
        );
      },
    );

    it('rejects unknown own string and symbol keys, even undefined-valued', async () => {
      await expect(buildPasswordService({ hashr: FAST })).rejects.toThrow(
        /^invalid password module options$/,
      );
      await expect(buildPasswordService({ extra: undefined })).rejects.toThrow(
        /^invalid password module options$/,
      );
      await expect(buildPasswordService({ [Symbol('x')]: 1 })).rejects.toThrow(
        /^invalid password module options$/,
      );
    });

    it('a throwing getter or Proxy trap gives the constant error', async () => {
      const getter = Object.defineProperty({}, 'hasher', {
        enumerable: true,
        get() {
          throw new Error('secret detail');
        },
      });
      await expect(buildPasswordService(getter)).rejects.toThrow(
        /^invalid password module options$/,
      );
      const proxy = new Proxy(
        {},
        {
          ownKeys() {
            throw new Error('secret detail');
          },
        },
      );
      await expect(buildPasswordService(proxy)).rejects.toThrow(
        /^invalid password module options$/,
      );
    });

    it('ignores inherited (polluted) keys', async () => {
      const proto = Object.prototype as Record<string, unknown>;
      proto.breachCheck = { fetch: () => Promise.reject(new Error('polluted')) };
      proto.policy = { minLength: 1000 };
      try {
        const service = await buildPasswordService({ hasher: FAST });
        expect(await service.check(PASSWORD)).toEqual({ ok: true, problems: [] });
      } finally {
        delete proto.breachCheck;
        delete proto.policy;
      }
    });

    it.each([true, 'yes', 1, null, [], () => ({})])(
      'breachCheck must be undefined, false or a plain object (%s)',
      async value => {
        await expect(buildPasswordService({ breachCheck: value })).rejects.toThrow(
          /^invalid password module options$/,
        );
      },
    );

    it('policy.breachChecker is not accepted (use breachCheck)', async () => {
      await expect(
        buildPasswordService({ policy: { breachChecker: { isBreached: async () => false } } }),
      ).rejects.toThrow(/^invalid password module options$/);
    });

    it('policy must be an object; a throwing policy getter gives the constant error', async () => {
      for (const policy of [null, 'x', 8, []]) {
        await expect(buildPasswordService({ policy })).rejects.toThrow(
          /^invalid password module options$/,
        );
      }
      const policy = Object.defineProperty({}, 'minLength', {
        enumerable: true,
        get() {
          throw new Error('secret detail');
        },
      });
      await expect(buildPasswordService({ policy })).rejects.toThrow(
        /^invalid password module options$/,
      );
    });

    it('snapshots policy arrays: later changes to the caller array do not change the policy', async () => {
      const forbiddenWords: unknown[] = ['alice'];
      const service = await buildPasswordService({ policy: { forbiddenWords } });
      forbiddenWords.push(42);
      forbiddenWords[0] = 'horse';
      expect(await service.check(PASSWORD)).toEqual({ ok: true, problems: [] });
      expect((await service.check('alice-is-my-password')).problems).toEqual([
        'contains_forbidden_word',
      ]);
    });

    it('a throwing trap on a policy array gives the constant error', async () => {
      const forbiddenWords = new Proxy(['alice'], {
        get(target, key, receiver) {
          if (key === 'length') throw new Error('secret detail');
          return Reflect.get(target, key, receiver) as unknown;
        },
      });
      await expect(buildPasswordService({ policy: { forbiddenWords } })).rejects.toThrow(
        /^invalid password module options$/,
      );
    });

    it('validates policy and breachCheck before building the hasher', async () => {
      const hasher = { memoryKiB: 1 }; // invalid too: must not be reached first
      await expect(buildPasswordService({ hasher, policy: { minLength: 0 } })).rejects.toThrow(
        /^invalid password policy options$/,
      );
      await expect(
        buildPasswordService({ hasher, breachCheck: { timeoutMs: -1 } }),
      ).rejects.toThrow(/^invalid breach checker options$/);
      await expect(buildPasswordService({ hasher, breachCheck: true })).rejects.toThrow(
        /^invalid password module options$/,
      );
    });

    it('accepts a null-prototype breachCheck object', async () => {
      const f = cleanFetch();
      const breachCheck = Object.assign(Object.create(null) as object, { fetch: f });
      const service = await buildPasswordService({ breachCheck });
      expect((await service.check(PASSWORD)).ok).toBe(true);
      expect(f).toHaveBeenCalledTimes(1);
    });

    it('zeroPeppers tolerates odd pepper shapes (the hasher still rejects them)', async () => {
      const throwing = new Proxy([], {
        get() {
          throw new Error('trap');
        },
      });
      for (const peppers of [{}, ['p1', { id: 'p1' }], throwing]) {
        await expect(
          buildPasswordService({ hasher: { ...FAST, peppers } }, { zeroPeppers: true }),
        ).rejects.toThrow(/^invalid password hasher options$/);
      }
      const plain = await buildPasswordService({ hasher: FAST }, { zeroPeppers: true });
      expect(plain).toBeDefined();
    });

    it('nested options are validated by auth-password with its constant messages', async () => {
      await expect(buildPasswordService({ hasher: { memoryKiB: 1 } })).rejects.toThrow(
        /^invalid password hasher options$/,
      );
      await expect(buildPasswordService({ breachCheck: { timeoutMs: -1 } })).rejects.toThrow(
        /^invalid breach checker options$/,
      );
    });

    it('invalid policy options fail when the service is built, not at the first check', async () => {
      await expect(buildPasswordService({ policy: { minLength: 0 } })).rejects.toThrow(
        /^invalid password policy options$/,
      );
      await expect(buildPasswordService({ policy: { maxLength: 10 } })).rejects.toThrow(
        /^invalid password policy options$/,
      );
    });
  });
});

describe('PasswordService construction', () => {
  const hasher = {
    hash: async () => '',
    verify: async () => false,
    needsRehash: () => false,
    verifyDummy: async () => false as const,
  };
  const { proxy: revoked, revoke } = Proxy.revocable({}, {});
  revoke();

  it.each([
    ['no arguments', []],
    ['no policy', [hasher]],
    ['a non-object policy', [hasher, 'policy']],
    ['a hasher missing verifyDummy', [{ ...hasher, verifyDummy: undefined }, {}]],
    ['a non-function hash', [{ ...hasher, hash: 'x' }, {}]],
    ['a revoked Proxy hasher', [revoked, {}]],
  ])('throws the constant error for %s', (_, args) => {
    const Ctor = PasswordService as unknown as new (...a: unknown[]) => PasswordService;
    expect(() => new Ctor(...(args as unknown[]))).toThrow(/^invalid password service$/);
  });

  it('accepts a hasher with the four functions and an object policy', () => {
    expect(new PasswordService(hasher as never, {})).toBeInstanceOf(PasswordService);
  });

  it('a feature module providing PasswordService itself fails boot', async () => {
    @Module({ providers: [PasswordService] })
    class Feature {}
    await expect(
      Test.createTestingModule({ imports: [Feature] })
        .compile()
        .then(m => m.createNestApplication().init()),
    ).rejects.toThrow(/^invalid password service$/);
  });
});
