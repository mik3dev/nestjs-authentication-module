import { type LogLevel, ValidationPipe } from '@nestjs/common';
import { HttpAdapterHost, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { AppModule } from './app.module.js';
import type { AuthServerConfig } from './config.js';
import { BodyParserErrorFilter, JSON_BODY_OPTIONS, invalidRequest } from './http-errors.js';
import { createPool } from './storage/pg/pool.js';
import { PasswordBusyFilter } from './password-busy.filter.js';
import { seedAdmin } from './users/seed.js';
import { UsersRepository } from './users/users.repository.js';

/**
 * Builds the issuer app (Express). The app is initialized (`app.init()` already ran, so
 * `request(app.getHttpServer())` works) but not listening: call `app.listen(port)` to serve.
 * A boot failure releases what it opened: the Postgres pool is created first and ended if
 * `NestFactory.create` (provider factories) fails; after that, `app.close()` ends it.
 */
export async function createApp(
  config: AuthServerConfig,
  options: { logger?: false | LogLevel[]; env?: Readonly<Record<string, string | undefined>> } = {},
): Promise<NestExpressApplication> {
  const pool =
    config.databaseUrl === undefined
      ? undefined
      : await createPool(config.databaseUrl, config.resourceApiDbRole && { readerRole: config.resourceApiDbRole });
  let app: NestExpressApplication;
  try {
    app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config, pool), {
      abortOnError: false, // boot errors reject instead of aborting the process
      bodyParser: false, // Nest's defaults also register urlencoded (100 kb): only capped JSON below
      ...(options.logger === undefined ? {} : { logger: options.logger }), // default: Nest's logger
    });
  } catch (error) {
    await pool?.end();
    throw error;
  }
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      exceptionFactory: invalidRequest,
    }),
  );
  // Before init: the only body parser (the API speaks JSON only).
  app.useBodyParser('json', JSON_BODY_OPTIONS);
  app.disable('x-powered-by');
  const { httpAdapter } = app.get(HttpAdapterHost);
  // The catch-all goes first: Nest tries the filters from last to first.
  app.useGlobalFilters(new BodyParserErrorFilter(httpAdapter), new PasswordBusyFilter(httpAdapter));
  try {
    await app.init();
    await seedAdmin(options.env ?? {}, app.get(UsersRepository), app.get(PasswordService));
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
