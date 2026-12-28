import { describe, expect, it } from 'vitest';
import * as api from './index';

// Everything here is covered by semver from 1.0.0 on: removing a name is a major version.
describe('public API', () => {
  it('exports exactly these values', () => {
    expect(Object.keys(api).sort()).toEqual([
      'KeyError',
      'KeysUnavailableError',
      'MemoryKeyStore',
      'RemoteJwks',
      'SIGNING_ALGORITHMS',
      'StaticKeyStore',
      'TokenError',
      'assertDistinctKeys',
      'importKey',
      'keyStoreResolver',
      'localKeyResolver',
      'signJwt',
      'toPublicJwks',
      'verifyJwt',
    ]);
  });
});
