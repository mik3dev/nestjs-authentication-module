import { Logger } from '@nestjs/common';
import { Pool } from 'pg';
import { migrate, PgTokenRevocationStore } from 'auth-server/storage/pg-revocation';
import { loadResourceApiConfig } from './config.js';
import { createApp } from './create-app.js';

const config = loadResourceApiConfig(process.env);

// With DATABASE_URL the denylist is the issuer's table, so a logout there is honoured here before `exp`.
let pool: Pool | undefined;
if (config.databaseUrl !== undefined) {
  pool = new Pool({ connectionString: config.databaseUrl });
  // An idle client error must not crash the process; constant message, no details.
  pool.on('error', () => new Logger('Postgres').warn('Postgres idle client error'));
  await migrate(pool);
}

const app = await createApp(config, pool && { revocationStore: new PgTokenRevocationStore(pool) });
app.enableShutdownHooks();
if (pool) app.getHttpServer().on('close', () => void pool.end());
await app.listen(config.port);
