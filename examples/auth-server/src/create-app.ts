import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module.js';
import type { AuthServerConfig } from './config.js';

/**
 * Builds the issuer app (Express). The app is initialized (`app.init()` already ran, so
 * `request(app.getHttpServer())` works) but not listening: call `app.listen(port)` to serve.
 */
export async function createApp(config: AuthServerConfig): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config), {
    abortOnError: false, // boot errors reject instead of aborting the process
  });
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
  // Before init: replaces the default parsers for these types with size-capped ones.
  app.useBodyParser('json', { limit: '10kb' });
  app.useBodyParser('urlencoded', { limit: '10kb', extended: true });
  await app.init();
  return app;
}
