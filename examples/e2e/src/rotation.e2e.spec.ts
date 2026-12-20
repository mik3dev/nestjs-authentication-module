import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Stack, adminSession, bearer, login, newUser, part, startStack } from './harness.js';

describe('key rotation without downtime', () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await startStack();
  });
  afterAll(() => stack.stop());

  it('resource-api keeps accepting old and new tokens, with a single JWKS fetch', async () => {
    const issuer = request(stack.issuerUrl);
    const api = request(stack.apiUrl);
    const before = await newUser(stack);
    const admin = await adminSession(stack);
    const published = (await issuer.get('/.well-known/jwks.json')).body.keys as { kid: string }[];
    const oldKid = part(before.accessToken, 0).kid as string;
    expect(published.map((k) => k.kid)).toContain(oldKid);

    const baseline = stack.jwksHits();
    expect((await api.get('/notes').set(...bearer(before.accessToken))).status).toBe(200);
    expect(stack.jwksHits()).toBe(baseline + 1); // cold cache: the first request fetches the set

    const rotated = await issuer.post('/admin/keys/rotate').set(...bearer(admin.accessToken));
    expect(rotated.status).toBe(200);
    const after = await login(stack, before.email);
    const newKid = part(after.accessToken, 0).kid as string;
    expect(newKid).not.toBe(oldKid);
    expect(newKid).toBe(rotated.body.active);
    expect(published.map((k) => k.kid)).toContain(newKid); // pre-published as `next`

    expect((await api.get('/notes').set(...bearer(before.accessToken))).status).toBe(200); // old kid
    expect((await api.get('/notes').set(...bearer(after.accessToken))).status).toBe(200); // new kid
    expect(stack.jwksHits()).toBe(baseline + 1); // no extra fetch
  });
});
