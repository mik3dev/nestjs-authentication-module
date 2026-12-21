import type { LogLevel } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { loadResourceApiConfig } from './config.js';
import { createApp } from './create-app.js';

/**
 * What `main.ts` runs: config from `env`, the app, shutdown hooks (SIGTERM / SIGINT close the app,
 * which ends the revocation pool through its `onApplicationShutdown`), then listen.
 * `port` overrides `PORT` (tests use 0).
 */
export async function serve(
  env: Readonly<Record<string, string | undefined>>,
  options: { logger?: false | LogLevel[]; port?: number } = {},
): Promise<NestExpressApplication> {
  const config = loadResourceApiConfig(env);
  const app = await createApp(config, options.logger === undefined ? {} : { logger: options.logger });
  app.enableShutdownHooks();
  try {
    await app.listen(options.port ?? config.port);
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
