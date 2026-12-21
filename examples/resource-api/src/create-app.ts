import type { LogLevel } from '@nestjs/common';
import { HttpAdapterHost, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import type { TokenRevocationStore } from '@mik3dev/nestjs-auth';
import { AppModule } from './app.module.js';
import type { ResourceApiConfig } from './config.js';
import { BodyParserErrorFilter, JSON_BODY_OPTIONS } from './http-errors.js';
import { openRevocationPool } from './revocation.js';
import { CappedIoAdapter } from './socket-io.adapter.js';

/**
 * Builds the resource server (Express + socket.io). The app is initialized (`app.init()` already
 * ran, so `request(app.getHttpServer())` works) but not listening: call `app.listen(port)` to serve.
 * The denylist: `options.revocationStore` (tests) or, with `config.revocationDatabaseUrl`, the
 * issuer's `revoked_jtis` read through the reader role. That pool is opened first and ended if
 * `NestFactory.create` fails; after that the app ends it on close.
 */
export async function createApp(
  config: ResourceApiConfig,
  options: { revocationStore?: TokenRevocationStore; logger?: false | LogLevel[] } = {},
): Promise<NestExpressApplication> {
  const pool =
    options.revocationStore === undefined && config.revocationDatabaseUrl !== undefined
      ? await openRevocationPool(config.revocationDatabaseUrl)
      : undefined;
  let app: NestExpressApplication;
  try {
    const module = AppModule.forRoot(config, {
      ...(options.revocationStore === undefined ? {} : { revocationStore: options.revocationStore }),
      ...(pool === undefined ? {} : { pool }),
    });
    app = await NestFactory.create<NestExpressApplication>(module, {
      abortOnError: false, // boot errors reject instead of aborting the process
      bodyParser: false, // only capped JSON below
      ...(options.logger === undefined ? {} : { logger: options.logger }), // default: Nest's logger
    });
  } catch (error) {
    await pool?.end();
    throw error;
  }
  app.useWebSocketAdapter(new CappedIoAdapter(app));
  app.useBodyParser('json', JSON_BODY_OPTIONS);
  app.disable('x-powered-by');
  app.useGlobalFilters(new BodyParserErrorFilter(app.get(HttpAdapterHost).httpAdapter));
  try {
    await app.init();
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
