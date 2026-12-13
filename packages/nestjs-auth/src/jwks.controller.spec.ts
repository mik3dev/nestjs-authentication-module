import { createPublicKey } from 'node:crypto';
import { describe, it, expect, vi } from 'vitest';
import { JwksController } from './jwks.controller';
import type { JwksService } from './jwks.service';
import { testPair } from './__fixtures__/keys';

const service = (
  publicKey: string,
): JwksService & { getSigningKeys: ReturnType<typeof vi.fn> } => ({
  getSigningKeys: vi.fn(() => Promise.resolve([{ kid: 'k1', publicKey }])),
});

describe('JwksController', () => {
  it('publishes the configured RSA key as a JWK', async () => {
    const { keys } = await new JwksController(service(testPair.publicKey)).getJwks();
    const expected = createPublicKey(testPair.publicKey).export({ format: 'jwk' });

    expect(keys).toHaveLength(1);
    expect(keys[0]).toEqual({
      kty: 'RSA',
      n: expected.n,
      e: expected.e,
      kid: 'k1',
      use: 'sig',
      alg: 'RS256',
    });
  });

  it('never publishes private components, even if given a private key', async () => {
    const { keys } = await new JwksController(service(testPair.privateKey)).getJwks();
    expect(Object.keys(keys[0]).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
  });

  it('computes the JWKS once', async () => {
    const jwks = service(testPair.publicKey);
    const controller = new JwksController(jwks);
    await controller.getJwks();
    await controller.getJwks();
    expect(jwks.getSigningKeys).toHaveBeenCalledTimes(1);
  });

  it('fails instead of serving a fake key when conversion fails', async () => {
    await expect(new JwksController(service('not-a-pem')).getJwks()).rejects.toThrow(/JWKS/);
  });

  it('retries after a failure', async () => {
    const jwks = service(testPair.publicKey);
    jwks.getSigningKeys.mockRejectedValueOnce(new Error('boom'));
    const controller = new JwksController(jwks);
    await expect(controller.getJwks()).rejects.toThrow();
    await expect(controller.getJwks()).resolves.toHaveProperty('keys');
  });

  it('is cacheable by clients', () => {
    const headers = Reflect.getMetadata('__headers__', JwksController.prototype.getJwks) as Array<{
      name: string;
      value: string;
    }>;
    expect(headers).toContainEqual({ name: 'Cache-Control', value: 'public, max-age=300' });
  });
});
