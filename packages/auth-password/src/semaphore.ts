export type Limiter = <T>(fn: () => Promise<T>) => Promise<T>;

/** FIFO counting semaphore: at most `max` tasks run at once; waiters are never rejected. */
export function createSemaphore(max: number): Limiter {
  let active = 0;
  const waiters: (() => void)[] = [];

  const acquire = (): Promise<void> | undefined => {
    if (active < max) {
      active++;
      return undefined;
    }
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
