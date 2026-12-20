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
      expect([400, 413, 415]).toContain(res.status);
      expect(res.body).toEqual({ message: 'invalid request' });
      expect(res.text).not.toContain('accessToken');
    }
  });
});
