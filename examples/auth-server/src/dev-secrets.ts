import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { link, open, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { createEnvelope, generateKek } from '@mik3dev/auth-envelope';
import { importKey } from '@mik3dev/nestjs-auth';

const KEK_ID = 'kek-1';
const PEPPER_ID = 'pepper-1';

/** Fresh Ed25519 key (PKCS#8 PEM) and its kid: the RFC 7638 thumbprint, as importKey derives it. */
async function newSigningKey(): Promise<{ kid: string; pem: string }> {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const { kid } = await importKey({ privateKey: pem, alg: 'Ed25519' });
  return { kid, pem };
}

/** Env for a local run: a fresh KEK, two sealed signing keys (active + next) and a sealed pepper. */
export async function generateDevSecrets(): Promise<Record<string, string>> {
  const { key } = generateKek('aes-kw');
  const envelope = createEnvelope({ keks: [{ id: KEK_ID, mode: 'aes-kw', key, current: true }] });
  const [active, next] = await Promise.all([newSigningKey(), newSigningKey()]);
  const pepper = randomBytes(32);
  try {
    return {
      PORT: '3000',
      ISSUER: 'http://localhost:3000',
      AUDIENCE: 'example-api',
      WEB_ORIGIN: 'http://localhost:5173',
      KEK: key,
      KEK_ID,
      SIGNING_KEY_ACTIVE_KID: active.kid,
      SIGNING_KEY_ACTIVE_SEALED: await envelope.seal(active.pem, `boot:signing-key:${active.kid}`),
      SIGNING_KEY_NEXT_KID: next.kid,
      SIGNING_KEY_NEXT_SEALED: await envelope.seal(next.pem, `boot:signing-key:${next.kid}`),
      PEPPER_ID,
      PEPPER_SEALED: await envelope.seal(pepper, `boot:password-pepper:${PEPPER_ID}`),
    };
  } finally {
    pepper.fill(0);
  }
}

/**
 * The temp file next to `file` (same filesystem, so `link` works): a dot file ending in
 * `.dev-secrets.tmp`, which the repo's .gitignore ignores anywhere. If the process dies between
 * writing it and the cleanup, the leftover holds every secret but cannot be committed by accident.
 */
export function devSecretsTempPath(file: string): string {
  return join(dirname(file), `.${basename(file)}.${randomBytes(6).toString('hex')}.dev-secrets.tmp`);
}

/**
 * Writes the secrets to `file` (mode 0600) only when it does not exist. Returns whether it wrote.
 * An existing file is detected before any key is generated; the real guard is still the link:
 * the content goes to a temp file first and is hard-linked into place (link fails with EEXIST, so
 * an existing file is never overwritten and a failed write never leaves a partial target). The
 * temp file is removed on success and on every failure.
 */
export async function writeDevSecrets(
  file: string,
  generate: () => Promise<Record<string, string>> = generateDevSecrets,
): Promise<boolean> {
  if (existsSync(file)) return false;
  const secrets = await generate();
  const tmp = devSecretsTempPath(file);
  try {
    const handle = await open(tmp, 'wx', 0o600);
    try {
      await handle.writeFile(`${Object.entries(secrets).map(([k, v]) => `${k}=${v}`).join('\n')}\n`);
    } finally {
      await handle.close();
    }
    await link(tmp, file);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw error;
  } finally {
    await unlink(tmp).catch(() => undefined);
  }
}
