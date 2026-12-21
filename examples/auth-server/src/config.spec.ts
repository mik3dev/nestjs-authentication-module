import { execFile } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createEnvelope, EnvelopeError } from '@mik3dev/auth-envelope';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadAuthServerConfig } from './config.js';
import { devSecretsTempPath, generateDevSecrets, writeDevSecrets } from './dev-secrets.js';

describe('loadAuthServerConfig', () => {
  it('parses generated dev secrets with defaults', async () => {
    const config = loadAuthServerConfig(await generateDevSecrets());
    expect(config.kek.byteLength).toBe(32);
    expect(config.accessTtlSec).toBe(300);
    expect(config.refreshTtlSec).toBe(86400);
    expect(config.loginLimit).toEqual({ limit: 5, ttlMs: 60000 });
    expect(config.accountLoginLimit).toEqual({ limit: 10, ttlMs: 900000 });
    expect(config.hibp).toBe(false);
    expect(config.rotateMinIntervalSec).toBe(900);
    expect(config.sessionMaxAgeSec).toBe(604800);
    expect(config.databaseUrl).toBeUndefined();
    expect(config.sealedSigningKeys.active.kid).not.toBe(config.sealedSigningKeys.next.kid);
  });

  it('rejects a missing KEK without echoing any value', async () => {
    const env = await generateDevSecrets();
    const { KEK, ...rest } = env;
    let message = '';
    try {
      loadAuthServerConfig(rest);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/invalid config: KEK/);
    for (const value of Object.values({ ...rest, KEK })) expect(message).not.toContain(value);
  });

  it.each([
    ['ISSUER', 'http://localhost:3000/'],
    ['ISSUER', 'localhost:3000'],
    ['WEB_ORIGIN', 'http://localhost:5173/app'],
    ['PORT', '0'],
    ['PORT', '65536'],
    ['PORT', '3000.5'],
    ['ACCESS_TTL_SEC', '-1'],
    ['LOGIN_LIMIT', 'abc'],
    ['LOGIN_ACCOUNT_LIMIT', '0'],
    ['LOGIN_ACCOUNT_TTL_MS', 'x'],
    ['KEK', 'AAAA'],
    ['HIBP', 'yes'],
    ['ROTATE_MIN_INTERVAL_SEC', '0'],
    ['SESSION_MAX_AGE_SEC', '0'],
    ['SESSION_MAX_AGE_SEC', '7d'],
    ['ROTATE_MIN_INTERVAL_SEC', '1.5'],
    ['SIGNING_KEY_NEXT_KID', 'same'],
  ])('rejects invalid %s=%s', async (name, value) => {
    const env = await generateDevSecrets();
    const patched = {
      ...env,
      ...(name === 'SIGNING_KEY_NEXT_KID' ? { SIGNING_KEY_ACTIVE_KID: value } : {}),
      [name]: value,
    };
    expect(() => loadAuthServerConfig(patched)).toThrow(`invalid config: ${name}`);
  });

  it('reads the resource-api reader role (name, optional password) only with DATABASE_URL', async () => {
    const env = { ...(await generateDevSecrets()), DATABASE_URL: 'postgres://x/y' };
    expect(loadAuthServerConfig(env).resourceApiDbRole).toBeUndefined();
    const password = 'p'.repeat(24);
    expect(
      loadAuthServerConfig({ ...env, RESOURCE_API_DB_ROLE: 'resource_api', RESOURCE_API_DB_PASSWORD: password }).resourceApiDbRole,
    ).toEqual({ name: 'resource_api', password });
    expect(loadAuthServerConfig({ ...env, RESOURCE_API_DB_ROLE: 'resource_api' }).resourceApiDbRole).toEqual({
      name: 'resource_api',
    });
  });

  it.each([
    ['RESOURCE_API_DB_ROLE', { RESOURCE_API_DB_ROLE: 'Resource-API' }],
    ['RESOURCE_API_DB_ROLE', { RESOURCE_API_DB_ROLE: 'postgres' }],
    ['RESOURCE_API_DB_ROLE', { RESOURCE_API_DB_ROLE: 'pg_monitor' }],
    ['RESOURCE_API_DB_ROLE', { RESOURCE_API_DB_ROLE: 'resource_api', DATABASE_URL: undefined }],
    ['RESOURCE_API_DB_PASSWORD', { RESOURCE_API_DB_PASSWORD: 'p'.repeat(24) }],
    ['RESOURCE_API_DB_PASSWORD', { RESOURCE_API_DB_ROLE: 'resource_api', RESOURCE_API_DB_PASSWORD: 'short' }],
    ['RESOURCE_API_DB_PASSWORD', { RESOURCE_API_DB_ROLE: 'resource_api', RESOURCE_API_DB_PASSWORD: `${'p'.repeat(20)} x` }],
  ])('rejects invalid %s without echoing it', async (name, patch) => {
    const env = { ...(await generateDevSecrets()), DATABASE_URL: 'postgres://x/y', ...patch };
    let message = '';
    try {
      loadAuthServerConfig(env);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toBe(`invalid config: ${name}`);
  });

  it('accepts optional values', async () => {
    const env = { ...(await generateDevSecrets()), HIBP: '1', DATABASE_URL: 'postgres://x/y', PORT: '4000' };
    const config = loadAuthServerConfig(env);
    expect(config).toMatchObject({ hibp: true, databaseUrl: 'postgres://x/y', port: 4000 });
  });
});

describe('writeDevSecrets', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'dev-secrets-'));
  });
  afterEach(() => rm(dir, { recursive: true, force: true }));

  it('creates .env.local with mode 0600 and never overwrites it', async () => {
    const file = join(dir, '.env.local');
    expect(await writeDevSecrets(file)).toBe(true);
    expect((await stat(file)).mode & 0o777).toBe(0o600);
    const first = await readFile(file);
    expect(await writeDevSecrets(file)).toBe(false);
    expect(await readFile(file)).toEqual(first);
  });

  it('writes a file whose values load as a valid config', async () => {
    const file = join(dir, '.env.local');
    await writeDevSecrets(file);
    const env = Object.fromEntries(
      (await readFile(file, 'utf8')).trim().split('\n').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
    );
    expect(() => loadAuthServerConfig(env)).not.toThrow();
  });

  it('keeps an existing file untouched', async () => {
    const file = join(dir, '.env.local');
    await writeFile(file, 'KEEP=1\n');
    expect(await writeDevSecrets(file)).toBe(false);
    expect(await readFile(file, 'utf8')).toBe('KEEP=1\n');
  });
});

describe('generated sealed values', () => {
  it('open under their declared contexts only', async () => {
    const env = await generateDevSecrets();
    const envelope = createEnvelope({
      keks: [{ id: env.KEK_ID, mode: 'aes-kw', key: env.KEK, current: true }],
    });
    const cases = [
      [env.SIGNING_KEY_ACTIVE_SEALED, `boot:signing-key:${env.SIGNING_KEY_ACTIVE_KID}`],
      [env.SIGNING_KEY_NEXT_SEALED, `boot:signing-key:${env.SIGNING_KEY_NEXT_KID}`],
      [env.PEPPER_SEALED, `boot:password-pepper:${env.PEPPER_ID}`],
    ] as const;
    for (const [sealed, context] of cases) {
      const opened = await envelope.open(sealed, context);
      expect(opened.byteLength).toBeGreaterThan(0);
      opened.fill(0);
      await expect(envelope.open(sealed, `${context}x`)).rejects.toBeInstanceOf(EnvelopeError);
    }
  });
});

describe('writeDevSecrets failures and CLI', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'dev-secrets-'));
  });
  afterEach(() => rm(dir, { recursive: true, force: true }));

  it('generates no keys when the target already exists', async () => {
    const file = join(dir, '.env.local');
    await writeFile(file, 'KEEP=1\n');
    const generate = vi.fn(generateDevSecrets);
    expect(await writeDevSecrets(file, generate)).toBe(false);
    expect(generate).not.toHaveBeenCalled();
    expect(await readFile(file, 'utf8')).toBe('KEEP=1\n');
    const fresh = join(dir, 'fresh.env');
    expect(await writeDevSecrets(fresh, generate)).toBe(true);
    expect(generate).toHaveBeenCalledTimes(1);
  });

  it('names its temp file so git ignores it (a crash mid-write cannot be committed), for any target name', async () => {
    const run = promisify(execFile);
    for (const name of ['.env.local', 'custom.env']) {
      const tmp = devSecretsTempPath(join(process.cwd(), name));
      expect(tmp.startsWith(join(process.cwd(), '.'))).toBe(true);
      // exit 0 = ignored (check-ignore needs no file on disk)
      await expect(run('git', ['check-ignore', '-q', tmp])).resolves.toBeDefined();
    }
  });

  it('leaves no temp file behind on success or when the target exists', async () => {
    const file = join(dir, '.env.local');
    await writeDevSecrets(file);
    await writeDevSecrets(file);
    expect(await readdir(dir)).toEqual(['.env.local']);
  });

  it('rejects and leaves nothing when the directory is missing', async () => {
    await expect(writeDevSecrets(join(dir, 'missing', '.env.local'))).rejects.toThrow();
    expect(await readdir(dir)).toEqual([]);
  });

  it('CLI writes 0600, prints only the path, and keeps the file on rerun', async () => {
    const file = join(dir, '.env.local');
    const run = () =>
      promisify(execFile)(process.execPath, ['--experimental-strip-types', 'scripts/dev-secrets.ts', file]);
    const first = await run();
    expect((await stat(file)).mode & 0o777).toBe(0o600);
    const content = await readFile(file, 'utf8');
    const kek = /^KEK=(.+)$/m.exec(content)?.[1] ?? '';
    expect(kek).not.toBe('');
    expect(first.stdout).toContain(file);
    expect(first.stdout + first.stderr).not.toContain(kek);
    await run();
    expect(await readFile(file, 'utf8')).toBe(content);
  });
});
