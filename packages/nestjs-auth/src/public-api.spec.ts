import { describe, expect, it } from 'vitest';
import * as envelope from './envelope/index';
import * as api from './index';
import * as password from './password/index';

// Everything here is covered by semver from 1.0.0 on: removing a name is a major version.
describe('public API', () => {
  it('exports exactly these values', () => {
    expect(Object.keys(api).sort()).toEqual([
      'AuthenticationClientModule',
      'AuthenticationModule',
      'AuthenticationService',
      'CsrfGuard',
      'CurrentUser',
      'JwksController',
      'JwtAuthGuard',
      'JwtClientAuthGuard',
      'KeyError',
      'MemoryKeyStore',
      'MemoryRefreshTokenStore',
      'MemoryTokenRevocationStore',
      'Public',
      'RequireAmr',
      'Roles',
      'SIGNING_ALGORITHMS',
      'Scopes',
      'StaticKeyStore',
      'TokenError',
      'UseClientAuth',
      'UseIssuerAuth',
      'fromBearerHeader',
      'fromCookie',
      'fromSocketIoHandshake',
      'importKey',
      'isPublic',
      'signJwt',
      'toPublicJwks',
    ]);
  });

  it('the subpaths export exactly these values', () => {
    expect(Object.keys(envelope).sort()).toEqual([
      'ENVELOPE',
      'EnvelopeError',
      'EnvelopeModule',
      'InjectEnvelope',
    ]);
    expect(Object.keys(password).sort()).toEqual([
      'PasswordModule',
      'PasswordQueueFullError',
      'PasswordService',
    ]);
  });
});
