import { type LogLevel, ValidationPipe } from '@nestjs/common';
import { HttpAdapterHost, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { AppModule } from './app.module.js';
import type { AuthServerConfig } from './config.js';
import { BodyParserErrorFilter, invalidRequest } from './http-errors.js';
import { seedAdmin } from './users/seed.js';
import { UsersRepository } from './users/users.repository.js';

/**
 * Builds the issuer app (Express). The app is initialized (`app.init()` already ran, so
 * `request(app.getHttpServer())` works) but not listening: call `app.listen(port)` to serve.
 */
export async function createApp(
  config: AuthServerConfig,
  options: { logger?: false | LogLevel[]; env?: Readonly<Record<string, string | undefined>> } = {},
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config), {
    abortOnError: false, // boot errors reject instead of aborting the process
    bodyParser: false, // Nest's defaults also register urlencoded (100 kb): only capped JSON below
    ...(options.logger === undefined ? {} : { logger: options.logger }), // default: Nest's logger
  });
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      exceptionFactory: invalidRequest,
    }),
  );
  // Before init: the only body parser (the API speaks JSON only).
  app.useBodyParser('json', { limit: '10kb' });
  app.useGlobalFilters(new BodyParserErrorFilter(app.get(HttpAdapterHost).httpAdapter));
  try {
    await seedAdmin(options.env ?? {}, app.get(UsersRepository), app.get(PasswordService));
    await app.init();
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
