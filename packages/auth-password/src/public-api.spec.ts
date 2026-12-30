import { describe, expect, it } from 'vitest';
import * as api from './index';

// Everything here is covered by semver from 1.0.0 on: removing a name is a major version.
describe('public API', () => {
  it('exports exactly these values', () => {
    expect(Object.keys(api).sort()).toEqual([
      'DEFAULT_PASSWORD_POLICY',
      'PasswordQueueFullError',
      'checkPassword',
      'createPasswordHasher',
      'generatePassphrase',
      'generatePassword',
      'hibpBreachChecker',
    ]);
  });
});
