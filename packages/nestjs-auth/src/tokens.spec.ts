import { describe, expect, it } from 'vitest';
import type { AuthClientModuleOptions, AuthModuleOptions } from './interfaces';
import * as tokens from './tokens';

describe('DI tokens', () => {
  it('are all Symbols (internal: none is exported from the package)', () => {
    const entries = Object.entries(tokens);
    expect(entries.length).toBeGreaterThan(0);
    for (const [name, value] of entries) expect([name, typeof value]).toEqual([name, 'symbol']);
  });
});

describe('validateUser type', () => {
  it('accepts object, boolean, null, undefined (sync or async) and rejects other results', () => {
    const ok: NonNullable<AuthModuleOptions['validateUser']>[] = [
      () => ({ id: 1 }),
      () => true,
      () => null,
      () => undefined,
      () => Promise.resolve(false),
    ];
    // @ts-expect-error a number is not a valid validateUser result
    const bad: AuthClientModuleOptions['validateUser'] = () => 42;
    expect([ok.length, typeof bad]).toEqual([5, 'function']);
  });
});
