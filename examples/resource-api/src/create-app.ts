import type { LogLevel } from '@nestjs/common';
import { HttpAdapterHost, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { IoAdapter } from '@nestjs/platform-socket.io';
import type { TokenRevocationStore } from '@mik3dev/nestjs-auth';
import { AppModule } from './app.module.js';
import type { ResourceApiConfig } from './config.js';
import { BodyParserErrorFilter } from './http-errors.js';

/**
 * Builds the resource server (Express + socket.io). The app is initialized (`app.init()` already
 * ran, so `request(app.getHttpServer())` works) but not listening: call `app.listen(port)` to serve.
 * `revocationStore` (optional) must see the issuer's revocations to honour logout before `exp`.
 */
export async function createApp(
  config: ResourceApiConfig,
  options: { revocationStore?: TokenRevocationStore; logger?: false | LogLevel[] } = {},
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config, options.revocationStore), {
    abortOnError: false, // boot errors reject instead of aborting the process
    bodyParser: false, // only capped JSON below
    ...(options.logger === undefined ? {} : { logger: options.logger }), // default: Nest's logger
  });
  app.useWebSocketAdapter(new IoAdapter(app));
  app.useBodyParser('json', { limit: '10kb' });
  app.useGlobalFilters(new BodyParserErrorFilter(app.get(HttpAdapterHost).httpAdapter));
  try {
    await app.init();
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
