import type { LogLevel } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { loadAuthServerConfig } from './config.js';
import { createApp } from './create-app.js';

/**
 * What `main.ts` runs: config from `env`, the app, shutdown hooks (SIGTERM / SIGINT close the app,
 * which ends the Postgres pool through `StorageModule.onApplicationShutdown`), then listen.
 */
export async function serve(
  env: Readonly<Record<string, string | undefined>>,
  options: { logger?: false | LogLevel[] } = {},
): Promise<NestExpressApplication> {
  const config = loadAuthServerConfig(env);
  const app = await createApp(config, { ...options, env });
  app.enableShutdownHooks();
  try {
    await app.listen(config.port);
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
