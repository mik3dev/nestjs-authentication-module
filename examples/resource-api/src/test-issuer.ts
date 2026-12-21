import { generateKeyPairSync } from 'node:crypto';
import { Test } from '@nestjs/testing';
import type { INestApplication } from '@nestjs/common';
import { AuthenticationModule, AuthenticationService } from '@mik3dev/nestjs-auth';

export const AUDIENCE = 'resource-api-test';
export const ISSUER = 'http://issuer.test';

export type TestIssuer = {
  app: INestApplication;
  /** Issuer origin and JWKS URL (the issuer listens on an ephemeral port). */
  issuer: string;
  jwksUrl: string;
  port: number;
  privateKey: string;
  issue: (sub: string, extra?: { roles?: string[]; scope?: string[] }) => Promise<string>;
  close: () => Promise<void>;
};

export const newPrivateKey = (): string =>
  generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

/**
 * In-test issuer: a tiny Nest app with AuthenticationModule (default Ed25519) that serves the
 * JWKS over http. Pass `privateKey` to build a second issuer with the same key (and so the same
 * kid) but another audience.
 */
export async function startIssuer(
  options: { audience?: string; issuer?: string; privateKey?: string; port?: number } = {},
): Promise<TestIssuer> {
  const privateKey = options.privateKey ?? newPrivateKey();
  const moduleRef = await Test.createTestingModule({
    imports: [
      AuthenticationModule.register({
        keys: [{ privateKey, alg: 'Ed25519' }],
        issuer: options.issuer ?? ISSUER,
        audience: options.audience ?? AUDIENCE,
        accessTokenExpiresIn: '15m',
        refreshTokenExpiresIn: '1h',
      }),
    ],
  }).compile();
  const app = moduleRef.createNestApplication({ logger: false });
  await app.init();
  await app.listen(options.port ?? 0, '127.0.0.1');
  const origin = (await app.getUrl()).replace('[::1]', '127.0.0.1');
  const service = app.get(AuthenticationService);
  return {
    app,
    issuer: options.issuer ?? ISSUER,
    jwksUrl: `${origin}/.well-known/jwks.json`,
    port: Number(new URL(origin).port),
    privateKey,
    issue: async (sub, extra = {}) => (await service.issueSession(sub, { amr: ['pwd'], ...extra })).accessToken,
    close: () => app.close(),
  };
}
