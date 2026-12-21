import { createServer } from 'node:net';
import { describe, expect, it } from 'vitest';
import { generateDevSecrets } from './dev-secrets.js';
import { serve } from './server.js';

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

describe('serve (the main.ts bootstrap)', () => {
  it('listens with shutdown hooks on (SIGTERM closes the app and its pool), removed on close', async () => {
    const before = process.listenerCount('SIGTERM');
    const port = await freePort();
    const app = await serve({ ...(await generateDevSecrets()), PORT: String(port) }, { logger: false });
    try {
      expect(process.listenerCount('SIGTERM')).toBe(before + 1);
      expect(app.getHttpServer().listening).toBe(true);
    } finally {
      await app.close();
    }
    expect(process.listenerCount('SIGTERM')).toBe(before);
  });
});
