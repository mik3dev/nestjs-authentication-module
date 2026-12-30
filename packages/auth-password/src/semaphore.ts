/**
 * `hash`, `verify` and `verifyDummy` reject with it when `maxQueue` calls already wait. The password was
 * not checked: answer 503, not 401.
 */
export class PasswordQueueFullError extends Error {
  constructor() {
    super('password hash queue is full');
    this.name = 'PasswordQueueFullError';
  }
}

export type Limiter = <T>(fn: () => Promise<T>) => Promise<T>;

/**
 * FIFO counting semaphore: at most `max` tasks run at once and at most `maxQueue` wait. One more is
 * refused with `PasswordQueueFullError`, without running it; a waiter never is.
 */
export function createSemaphore(max: number, maxQueue = Number.POSITIVE_INFINITY): Limiter {
  let active = 0;
  const waiters: (() => void)[] = [];

  const acquire = (): Promise<void> | undefined => {
    if (active < max) {
      active++;
      return undefined;
    }
    if (waiters.length >= maxQueue) throw new PasswordQueueFullError();
    return new Promise<void>((resolve) => waiters.push(resolve));
  };

  // Hands the slot straight to the next waiter (active stays the same), so a
  // newcomer can never jump the queue between release and wake-up.
  const release = (): void => {
    const next = waiters.shift();
    if (next) next();
    else active--;
  };

  return async <T>(fn: () => Promise<T>): Promise<T> => {
    await acquire();
    try {
      return await fn();
    } finally {
      release();
    }
  };
}
