import { type LogLevel, ValidationPipe } from '@nestjs/common';
import { HttpAdapterHost, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module.js';
import type { AuthServerConfig } from './config.js';
import { BodyParserErrorFilter, invalidRequest } from './http-errors.js';

/**
 * Builds the issuer app (Express). The app is initialized (`app.init()` already ran, so
 * `request(app.getHttpServer())` works) but not listening: call `app.listen(port)` to serve.
 */
export async function createApp(
  config: AuthServerConfig,
  options: { logger?: false | LogLevel[] } = {},
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config), {
    abortOnError: false, // boot errors reject instead of aborting the process
    ...(options.logger === undefined ? {} : { logger: options.logger }), // default: Nest's logger
  });
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      exceptionFactory: invalidRequest,
    }),
  );
  // Before init: replaces the default parsers for these types with size-capped ones.
  app.useBodyParser('json', { limit: '10kb' });
  app.useGlobalFilters(new BodyParserErrorFilter(app.get(HttpAdapterHost).httpAdapter));
  await app.init();
  return app;
}
