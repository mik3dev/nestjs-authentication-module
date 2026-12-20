import { createServer } from 'node:net';
import { describe, expect, it } from 'vitest';
import { bootOnFreePort } from './harness.js';

describe('bootOnFreePort', () => {
  const addrInUse = Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' });

  it('retries with a new port when the first one is taken', async () => {
    const ports = [1111, 2222];
    const tried: number[] = [];
    const result = await bootOnFreePort(
      async (port) => {
        tried.push(port);
        if (port === 1111) throw addrInUse;
        return port;
      },
      async () => ports.shift()!,
    );
    expect(result).toBe(2222);
    expect(tried).toEqual([1111, 2222]);
  });

  it('gives up after the attempts and rethrows', async () => {
    let calls = 0;
    await expect(
      bootOnFreePort(
        async () => {
          calls++;
          throw addrInUse;
        },
        async () => 1,
        3,
      ),
    ).rejects.toBe(addrInUse);
    expect(calls).toBe(3);
  });

  it('does not retry other errors', async () => {
    let calls = 0;
    await expect(
      bootOnFreePort(async () => {
        calls++;
        throw new Error('boom');
      }, async () => 1),
    ).rejects.toThrow('boom');
    expect(calls).toBe(1);
  });

  it('really hits EADDRINUSE on a listening port (the error code the retry keys on)', async () => {
    const held = createServer();
    await new Promise<void>((r) => held.listen(0, '127.0.0.1', r));
    const { port } = held.address() as { port: number };
    const second = createServer();
    const error = await new Promise<NodeJS.ErrnoException>((resolve) => {
      second.once('error', resolve);
      second.listen(port, '127.0.0.1');
    });
    await new Promise<void>((r) => held.close(() => r()));
    expect(error.code).toBe('EADDRINUSE');
  });
});
