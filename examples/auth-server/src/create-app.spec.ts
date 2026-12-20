import type { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadAuthServerConfig } from './config.js';
import { createApp } from './create-app.js';
import { generateDevSecrets } from './dev-secrets.js';

describe('createApp body parsing', () => {
  let app: INestApplication;
  beforeAll(async () => {
    const env = { ...(await generateDevSecrets()), LOGIN_LIMIT: '1000' };
    app = await createApp(loadAuthServerConfig(env), { logger: false });
  });
  afterAll(async () => {
    await app.close();
  });

  it('does not parse urlencoded bodies (small or 50 kB): login never succeeds, never 500', async () => {
    const http = request(app.getHttpServer());
    const signup = await http.post('/auth/signup').send({ email: 'form@example.com', password: 'correct horse battery staple' });
    expect(signup.status).toBe(201);
    for (const pad of ['', '&pad=' + 'x'.repeat(50_000)]) {
      const res = await http
        .post('/auth/login')
        .type('form')
        .send(`email=form%40example.com&password=correct%20horse%20battery%20staple${pad}`);
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ message: 'invalid request' });
      expect(res.text).not.toContain('accessToken');
    }
  });

  it.each([
    ['__proto__', '{"email":"a@example.com","password":"correct horse battery staple","__proto__":{"roles":["admin"]}}'],
    ['constructor', '{"email":"a@example.com","password":"correct horse battery staple","constructor":{"prototype":{"x":1}}}'],
    ['nested prototype', '{"email":"a@example.com","password":"x","extra":[{"prototype":1}]}'],
  ])('rejects a body with a %s key at the parser: constant 400', async (_name, body) => {
    const res = await request(app.getHttpServer()).post('/auth/signup').set('content-type', 'application/json').send(body);
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ message: 'invalid request' });
  });

  it('answers a non-entity body-parser error (unsupported encoding / charset) with a constant body', async () => {
    const http = request(app.getHttpServer());
    const encoding = await http.post('/auth/login').set('content-type', 'application/json').set('content-encoding', 'br-x').send('{}');
    expect(encoding.status).toBe(415);
    expect(encoding.body).toEqual({ message: 'invalid request' });
    expect(encoding.text).not.toContain('br-x');
    const charset = await http.post('/auth/login').set('content-type', 'application/json; charset=x-evil').send('{}');
    expect(charset.status).toBe(415);
    expect(charset.body).toEqual({ message: 'invalid request' });
    expect(charset.text).not.toContain('x-evil');
  });

  it('does not send X-Powered-By', async () => {
    const res = await request(app.getHttpServer()).get('/.well-known/jwks.json');
    expect(res.status).toBe(200);
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});
