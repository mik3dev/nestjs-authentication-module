import { describe, expect, it } from 'vitest';
import { serve } from './server.js';

describe('serve (the main.ts bootstrap)', () => {
  it('listens with shutdown hooks on, removed on close', async () => {
    const before = process.listenerCount('SIGTERM');
    const app = await serve(
      { ISSUER: 'http://localhost:3000', AUDIENCE: 'example-api', JWKS_URL: 'https://issuer.example/.well-known/jwks.json', PORT: '3999' },
      { logger: false, port: 0 },
    );
    try {
      expect(process.listenerCount('SIGTERM')).toBe(before + 1);
      expect(app.getHttpServer().listening).toBe(true);
    } finally {
      await app.close();
    }
    expect(process.listenerCount('SIGTERM')).toBe(before);
  });
});
