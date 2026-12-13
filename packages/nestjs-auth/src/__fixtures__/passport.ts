import { UnauthorizedException } from '@nestjs/common';

/** The part of a passport strategy the helper drives. */
interface Strategy {
  authenticate(req: unknown, options: object): void;
}

export type StrategyOutcome = { user: unknown } | { failed: true } | { error: unknown };

type Hooks = {
  success: (user: unknown) => void;
  fail: () => void;
  error: (err: unknown) => void;
};

/** Runs a real passport strategy against a fake request and reports the outcome. */
export function runStrategy(
  strategy: Strategy,
  req: Record<string, unknown>,
): Promise<StrategyOutcome> {
  return new Promise(resolve => {
    const hooked = Object.assign(Object.create(strategy) as Strategy & Hooks, {
      success: (user: unknown) => resolve({ user }),
      fail: () => resolve({ failed: true }),
      error: (error: unknown) => resolve({ error }),
    });
    hooked.authenticate(req, {});
  });
}

/** True when the guard would answer 401: passport `fail`, or an UnauthorizedException from validate(). */
export function rejected(outcome: StrategyOutcome): boolean {
  return (
    'failed' in outcome || ('error' in outcome && outcome.error instanceof UnauthorizedException)
  );
}

export const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } });
