import 'reflect-metadata';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { createEnvelope } from '@mik3dev/auth-envelope';
import { createPasswordHasher } from '@mik3dev/auth-password';
import { type AuthServerConfig, loadAuthServerConfig } from 'auth-server/config';
import { createApp as createIssuer } from 'auth-server/create-app';
import { generateDevSecrets } from 'auth-server/dev-secrets';
import { UsersRepository } from 'auth-server/users';
import { Pool } from 'pg';
import { createApp as createApi } from 'resource-api/create-app';
import { loadResourceApiConfig } from 'resource-api/config';
import request from 'supertest';

export const PASSWORD = 'correct horse battery staple';

export type StackOptions = {
  /** Postgres for the issuer (users, refresh tokens, revocation) and a shared denylist for the api. */
  databaseUrl?: string;
  /**
   * With `databaseUrl`: the issuer's migration creates / grants this role, and resource-api reads
   * the denylist as it (`REVOCATION_DATABASE_URL`), never as the issuer's owner role.
   */
  readerRole?: { name: string; password: string };
  accessTtlSec?: number;
  loginLimit?: { limit: number; ttlMs: number };
};

type IssuerApp = Awaited<ReturnType<typeof createIssuer>>;

export type Stack = {
  issuerUrl: string;
  apiUrl: string;
  config: AuthServerConfig;
  issuerApp: IssuerApp;
  admin: { email: string; password: string };
  /** resource-api's reader-role URL (Postgres stacks only). */
  revocationUrl?: string;
  /** Requests the issuer has served for `/.well-known/jwks.json` since boot. */
  jwksHits: () => number;
  stop: () => Promise<void>;
};

/** A free loopback port: the issuer's `ISSUER` must name its own origin before it listens. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

const isAddrInUse = (error: unknown): boolean => (error as NodeJS.ErrnoException | undefined)?.code === 'EADDRINUSE';

/**
 * Runs `boot(port)` on a free loopback port. Between `freePort` closing its probe and the issuer
 * listening, another process can take the port: retry with a new one (a few times, EADDRINUSE only).
 */
export async function bootOnFreePort<T>(
  boot: (port: number) => Promise<T>,
  pickPort: () => Promise<number> = freePort,
  attempts = 5,
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await boot(await pickPort());
    } catch (error) {
      if (!isAddrInUse(error) || attempt >= attempts) throw error;
    }
  }
}

/** Boots both real apps from their built dist on loopback ports, with fresh secrets per call. */
export const startStack = (options: StackOptions = {}): Promise<Stack> =>
  bootOnFreePort((port) => startStackOn(port, options));

async function startStackOn(port: number, options: StackOptions): Promise<Stack> {
  const issuerUrl = `http://127.0.0.1:${port}`;
  const admin = { email: `admin-${randomBytes(4).toString('hex')}@example.com`, password: randomBytes(18).toString('base64url') };
  const secrets = await generateDevSecrets();
  const base = loadAuthServerConfig({
    ...secrets,
    PORT: String(port),
    ISSUER: issuerUrl,
    ROTATE_MIN_INTERVAL_SEC: '1', // rotation specs run back to back; the default is 900
    ...(options.databaseUrl === undefined ? {} : { DATABASE_URL: options.databaseUrl }),
    ...(options.databaseUrl === undefined || options.readerRole === undefined
      ? {}
      : { RESOURCE_API_DB_ROLE: options.readerRole.name, RESOURCE_API_DB_PASSWORD: options.readerRole.password }),
    ...(options.accessTtlSec === undefined ? {} : { ACCESS_TTL_SEC: String(options.accessTtlSec) }),
  });
  // Flows run far past the production default of 5 logins/min; the throttle test sets its own.
  const config: AuthServerConfig = {
    ...base,
    loginLimit: options.loginLimit ?? { limit: 10_000, ttlMs: 60_000 },
    accountLoginLimit: { limit: 10_000, ttlMs: 60_000 }, // flows log the same users in many times
  };

  const issuerApp = await createIssuer(config, {
    logger: false,
    env: { ADMIN_EMAIL: admin.email, ADMIN_PASSWORD: admin.password },
  });
  let hits = 0;
  issuerApp.getHttpServer().on('request', (req: { url?: string }) => {
    if (req.url?.startsWith('/.well-known/jwks.json')) hits += 1;
  });
  let apiApp: Awaited<ReturnType<typeof createApi>> | undefined;
  const stop = async (): Promise<void> => {
    // Close in order (api, which ends its own pool, then the issuer), keep going past a failure, rethrow the first.
    const errors: unknown[] = [];
    for (const close of [() => apiApp?.close(), () => issuerApp.close()]) {
      try {
        await close();
      } catch (error) {
        errors.push(error);
      }
    }
    if (errors.length > 0) throw errors[0];
  };
  try {
    await issuerApp.listen(port, '127.0.0.1');
    const revocationUrl =
      options.databaseUrl !== undefined && options.readerRole !== undefined
        ? withCredentials(options.databaseUrl, options.readerRole)
        : undefined;
    const apiConfig = loadResourceApiConfig({
      PORT: '3001', // unused: the app listens on port 0 below
      ISSUER: issuerUrl,
      AUDIENCE: config.audience,
      JWKS_URL: `${issuerUrl}/.well-known/jwks.json`,
      DEV_INSECURE_JWKS: '1',
      ...(revocationUrl === undefined ? {} : { REVOCATION_DATABASE_URL: revocationUrl }),
    });
    apiApp = await createApi(apiConfig, { logger: false });
    await apiApp.listen(0, '127.0.0.1');
    const apiUrl = (await apiApp.getUrl()).replace('[::1]', '127.0.0.1');
    return {
      issuerUrl,
      apiUrl,
      config,
      issuerApp,
      admin,
      ...(revocationUrl === undefined ? {} : { revocationUrl }),
      jwksHits: () => hits,
      stop,
    };
  } catch (error) {
    await stop();
    throw error;
  }
}

export type Session = { accessToken: string; refreshToken: string; expiresIn: number };

export const bearer = (token: string): [string, string] => ['Authorization', `Bearer ${token}`];

let counter = 0;
export const newEmail = (): string => `user${++counter}-${randomBytes(3).toString('hex')}@example.com`;

export async function login(stack: Stack, email: string, password = PASSWORD): Promise<Session> {
  const res = await request(stack.issuerUrl).post('/auth/login').send({ email, password });
  if (res.status !== 200) throw new Error(`login failed: ${res.status}`);
  return res.body as Session;
}

/** Signs up a fresh user over HTTP and logs in. */
export async function newUser(stack: Stack): Promise<Session & { id: string; email: string }> {
  const email = newEmail();
  const res = await request(stack.issuerUrl).post('/auth/signup').send({ email, password: PASSWORD });
  if (res.status !== 201) throw new Error(`signup failed: ${res.status}`);
  return { id: res.body.id, email, ...(await login(stack, email)) };
}

export const adminSession = (stack: Stack): Promise<Session> => login(stack, stack.admin.email, stack.admin.password);

/** Creates a user whose hash was made with the default hasher (passes 2; the issuer's uses 3). */
export async function seedWeakUser(stack: Stack): Promise<{ id: string; email: string; hash: string }> {
  const { config } = stack;
  const envelope = createEnvelope({
    keks: [{ id: config.kekId, mode: 'aes-kw', key: Buffer.from(config.kek), current: true }],
  });
  const pepper = await envelope.open(config.sealedPepper.sealed, `boot:password-pepper:${config.sealedPepper.id}`);
  const weak = createPasswordHasher({ peppers: [{ id: config.sealedPepper.id, secret: pepper, current: true }] });
  pepper.fill(0);
  const email = newEmail();
  const hash = await weak.hash(PASSWORD);
  const created = await stack.issuerApp.get(UsersRepository).create({ email, passwordHash: hash });
  if (created === 'duplicate') throw new Error('unexpected duplicate');
  return { id: created.id, email, hash };
}

/** `url` with another role's credentials (same host, database and options). */
function withCredentials(url: string, role: { name: string; password: string }): string {
  const copy = new URL(url);
  copy.username = role.name;
  copy.password = role.password;
  return copy.toString();
}

/** Drops a role created by a test run (its grants went with the dropped schema). */
export async function dropRole(baseUrl: string, name: string): Promise<void> {
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(name)) throw new Error('invalid role name');
  const admin = new Pool({ connectionString: baseUrl });
  try {
    await admin.query(`DROP ROLE IF EXISTS "${name}"`);
  } finally {
    await admin.end();
  }
}

/** A URL whose connections use a fresh schema; the apps migrate it. `drop` removes the schema. */
export async function freshSchema(baseUrl: string): Promise<{ url: string; drop: () => Promise<void> }> {
  const schema = `e2e_${randomBytes(6).toString('hex')}`;
  const admin = new Pool({ connectionString: baseUrl });
  try {
    await admin.query(`CREATE SCHEMA "${schema}"`);
  } finally {
    await admin.end();
  }
  const url = new URL(baseUrl);
  url.searchParams.set('options', `-c search_path=${schema}`);
  return {
    url: url.toString(),
    drop: async () => {
      const cleanup = new Pool({ connectionString: baseUrl });
      try {
        await cleanup.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
      } finally {
        await cleanup.end();
      }
    },
  };
}

/** Decodes a JWT part (base64url JSON). */
export const part = (token: string, index: 0 | 1): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[index]!, 'base64url').toString('utf8'));
