import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';

const ITERATIONS = 4096; // Postgres' default scram_iterations
const SALT_BYTES = 16;

const hmac = (key: Buffer, text: string): Buffer => createHmac('sha256', key).update(text).digest();

/**
 * A SCRAM-SHA-256 verifier in the form Postgres stores (`pg_authid.rolpassword`), computed here so
 * `CREATE ROLE ... PASSWORD '<verifier>'` never carries the password itself: a failed statement
 * logged by the server (`log_min_error_statement`), `log_statement` or `pg_stat_statements` only
 * ever sees the salted verifier. RFC 5802 / 7677:
 *   SaltedPassword = PBKDF2-HMAC-SHA-256(password, salt, i), StoredKey = SHA-256(HMAC(SP, "Client Key")),
 *   ServerKey = HMAC(SP, "Server Key").
 * The password must be printable ASCII (config enforces it), for which SASLprep is the identity.
 */
export function scramSha256Verifier(password: string, salt: Buffer = randomBytes(SALT_BYTES)): string {
  if (salt.byteLength !== SALT_BYTES) throw new RangeError('salt must be 16 bytes');
  const salted = pbkdf2Sync(Buffer.from(password, 'utf8'), salt, ITERATIONS, 32, 'sha256');
  try {
    const storedKey = createHash('sha256').update(hmac(salted, 'Client Key')).digest('base64');
    const serverKey = hmac(salted, 'Server Key').toString('base64');
    return `SCRAM-SHA-256$${ITERATIONS}:${salt.toString('base64')}$${storedKey}:${serverKey}`;
  } finally {
    salted.fill(0);
  }
}
