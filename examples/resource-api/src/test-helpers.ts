import { type ResourceApiConfig, loadResourceApiConfig } from './config.js';
import { AUDIENCE, ISSUER, type TestIssuer } from './test-issuer.js';

export const configFor = (jwksUrl: string): ResourceApiConfig =>
  loadResourceApiConfig({ ISSUER, AUDIENCE, JWKS_URL: jwksUrl, DEV_INSECURE_JWKS: '1', PORT: '3001' });

export const bearer = (token: string): [string, string] => ['Authorization', `Bearer ${token}`];

export type { TestIssuer };
