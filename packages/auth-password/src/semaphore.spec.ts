import { describe, expect, it } from 'vitest';
import { createSemaphore, PasswordQueueFullError } from './semaphore';

interface Deferred {
  promise: Promise<void>;
  resolve: () => void;
  reject: (e: unknown) => void;
}

function deferred(): Deferred {
  let resolve!: () => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const tick = (): Promise<void> => new Promise((r) => setImmediate(r));

describe('createSemaphore', () => {
  it('runs at most max tasks at once and starts waiters in FIFO order', async () => {
    const limit = createSemaphore(2);
    const gates = Array.from({ length: 5 }, deferred);
    const started: number[] = [];
    let inFlight = 0;
    let maxInFlight = 0;
    const runs = gates.map((g, i) =>
      limit(async () => {
        started.push(i);
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await g.promise;
        inFlight--;
        return i;
      }),
    );
    await tick();
    expect(started).toEqual([0, 1]);
    gates[1]?.resolve();
    await tick();
    expect(started).toEqual([0, 1, 2]);
    gates[0]?.resolve();
    await tick();
    expect(started).toEqual([0, 1, 2, 3]);
    gates[3]?.resolve();
    gates[2]?.resolve();
    gates[4]?.resolve();
    expect(await Promise.all(runs)).toEqual([0, 1, 2, 3, 4]);
    expect(started).toEqual([0, 1, 2, 3, 4]);
    expect(maxInFlight).toBe(2);
  });

  it('releases the slot after a rejection', async () => {
    const limit = createSemaphore(1);
    const gate = deferred();
    const failing = limit(async () => {
      await gate.promise;
    });
    const next = limit(async () => 'ok');
    gate.reject(new Error('boom'));
    await expect(failing).rejects.toThrow('boom');
    await expect(next).resolves.toBe('ok');
  });

  it('releases the slot after a synchronous throw', async () => {
    const limit = createSemaphore(1);
    await expect(
      limit(() => {
        throw new Error('sync');
      }),
    ).rejects.toThrow('sync');
    await expect(limit(async () => 1)).resolves.toBe(1);
  });

  it('refuses a task once maxQueue others wait, without running it, and takes new ones after that', async () => {
    const limit = createSemaphore(1, 2);
    const gate = deferred();
    const running = limit(() => gate.promise);
    const waiting = [limit(async () => 'a'), limit(async () => 'b')];
    let ran = false;
    const refused = limit(async () => {
      ran = true;
    });
    await expect(refused).rejects.toBeInstanceOf(PasswordQueueFullError);
    gate.resolve();
    await running;
    expect(await Promise.all(waiting)).toEqual(['a', 'b']);
    expect(ran).toBe(false);
    await expect(limit(async () => 'later')).resolves.toBe('later');
  });

  it('with maxQueue 0 a task runs in a free slot or is refused', async () => {
    const limit = createSemaphore(1, 0);
    const gate = deferred();
    const running = limit(() => gate.promise);
    await expect(limit(async () => 1)).rejects.toBeInstanceOf(PasswordQueueFullError);
    gate.resolve();
    await running;
    await expect(limit(async () => 1)).resolves.toBe(1);
  });
});
