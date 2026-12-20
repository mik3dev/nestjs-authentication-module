import type { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from './create-app.js';
import { configFor } from './test-helpers.js';

describe('resource-api bootstrap hardening', () => {
  let app: INestApplication;
  beforeAll(async () => {
    app = await createApp(configFor('http://127.0.0.1:1/.well-known/jwks.json'), { logger: false });
  });
  afterAll(async () => {
    await app.close();
  });

  it('rejects a body with a __proto__ / constructor key at the parser: constant 400', async () => {
    for (const body of ['{"__proto__":{"a":1}}', '{"x":{"constructor":{"prototype":{}}}}']) {
      const res = await request(app.getHttpServer()).post('/notes').set('content-type', 'application/json').send(body);
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ message: 'invalid request' });
    }
  });

  it('answers an unsupported content encoding with a constant 415 body', async () => {
    const res = await request(app.getHttpServer())
      .post('/notes')
      .set('content-type', 'application/json')
      .set('content-encoding', 'br-x')
      .send('{}');
    expect(res.status).toBe(415);
    expect(res.body).toEqual({ message: 'invalid request' });
  });

  it('does not send X-Powered-By', async () => {
    const res = await request(app.getHttpServer()).get('/notes');
    expect(res.status).toBe(401);
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});
