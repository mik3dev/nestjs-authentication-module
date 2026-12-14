import { describe, expect, it } from 'vitest';

import { passesCsrf } from './csrf';

const cfg = { csrf: true, allowedOrigins: ['https://app.test'] } as const;
const post = (headers: Record<string, unknown>) => ({ method: 'POST', headers });

describe('passesCsrf', () => {
  it('allows safe methods unless alwaysCheck', () => {
    expect(passesCsrf({ method: 'GET', headers: {} }, cfg, { alwaysCheck: false })).toBe(true);
    expect(passesCsrf({ method: 'head', headers: {} }, cfg, { alwaysCheck: false })).toBe(true);
    expect(passesCsrf({ method: 'OPTIONS', headers: {} }, cfg, { alwaysCheck: false })).toBe(true);
    expect(passesCsrf({ method: 'GET', headers: {} }, cfg, { alwaysCheck: true })).toBe(false);
  });

  it('allows same-origin fetch metadata', () => {
    expect(passesCsrf(post({ 'sec-fetch-site': 'same-origin' }), cfg, { alwaysCheck: false })).toBe(true);
    expect(passesCsrf(post({ 'sec-fetch-site': 'same-site' }), cfg, { alwaysCheck: false })).toBe(false);
  });

  it('matches origin exactly', () => {
    const run = (origin: unknown) => passesCsrf(post({ origin }), cfg, { alwaysCheck: false });
    expect(run('https://app.test')).toBe(true);
    expect(run('https://app.test, https://evil.test')).toBe(false);
    expect(run('https://app.test/')).toBe(false);
    expect(run('null')).toBe(false);
    expect(run(['https://app.test'])).toBe(false);
  });

  it('denies with no headers, missing method, or bad request', () => {
    expect(passesCsrf(post({}), cfg, { alwaysCheck: false })).toBe(false);
    expect(passesCsrf({ headers: {} }, cfg, { alwaysCheck: false })).toBe(false);
    expect(passesCsrf(undefined, cfg, { alwaysCheck: false })).toBe(false);
  });

  it('is disabled by cfg.csrf false', () => {
    expect(passesCsrf(post({}), { csrf: false, allowedOrigins: [] }, { alwaysCheck: true })).toBe(true);
  });

  it('ignores inherited headers', () => {
    const headers = Object.create({ origin: 'https://app.test' }) as object;
    expect(passesCsrf({ method: 'POST', headers }, cfg, { alwaysCheck: false })).toBe(false);
  });

  it('behaves the same for a Fastify-shaped request', () => {
    const request = { method: 'POST', headers: { origin: 'https://app.test' } };
    expect(passesCsrf(request, cfg, { alwaysCheck: false })).toBe(true);
  });

  it('uses originalMethod when present (method-override defence)', () => {
    const req = { method: 'GET', originalMethod: 'POST', headers: {} };
    expect(passesCsrf(req, cfg, { alwaysCheck: false })).toBe(false);
    const routedPost = { method: 'POST', originalMethod: 'GET', headers: {} };
    expect(passesCsrf(routedPost, cfg, { alwaysCheck: false })).toBe(false);
    const bothSafe = { method: 'GET', originalMethod: 'GET', headers: {} };
    expect(passesCsrf(bothSafe, cfg, { alwaysCheck: false })).toBe(true);
  });

  it('reads method through the prototype (Fastify-like getter)', () => {
    class FastifyLikeRequest {
      readonly headers = {};
      constructor(private readonly raw: { method: string }) {}
      get method(): string {
        return this.raw.method;
      }
    }
    const get = new FastifyLikeRequest({ method: 'GET' });
    const postReq = new FastifyLikeRequest({ method: 'POST' });
    expect(passesCsrf(get, cfg, { alwaysCheck: false })).toBe(true);
    expect(passesCsrf(postReq, cfg, { alwaysCheck: false })).toBe(false);
  });
});
