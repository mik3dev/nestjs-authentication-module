export type AuthServerConfig = {
  port: number;
  issuer: string;
  audience: string;
  webOrigin: string;
  kek: Uint8Array;
  kekId: string;
  sealedSigningKeys: {
    active: { kid: string; sealed: string };
    next: { kid: string; sealed: string };
  };
  sealedPepper: { id: string; sealed: string };
  accessTtlSec: number;
  refreshTtlSec: number;
  /** Absolute session lifetime: refreshing never extends a session past it (library `sessionMaxAge`). */
  sessionMaxAgeSec: number;
  hibp: boolean;
  databaseUrl?: string;
  /**
   * The least-privilege Postgres role resource-api connects as (`SELECT` on `revoked_jtis` only),
   * set up by the issuer's migration. Without `password` the role must already exist.
   */
  resourceApiDbRole?: { name: string; password?: string };
  loginLimit: { limit: number; ttlMs: number };
  /** Per-account (normalized email) budget shared by the password login routes. */
  accountLoginLimit: { limit: number; ttlMs: number };
  /** Minimum time between two key rotations (the client JWKS cache must outlive the `next` pre-publication). */
  rotateMinIntervalSec: number;
};

type Env = Readonly<Record<string, string | undefined>>;

// Errors name the variable only: never its value (it may be a secret).
const invalid = (name: string): never => {
  throw new Error(`invalid config: ${name}`);
};

function text(env: Env, name: string, pattern: RegExp): string {
  const value = env[name];
  return typeof value === 'string' && pattern.test(value) ? value : invalid(name);
}

function int(env: Env, name: string, fallback: number): number {
  const value = env[name];
  if (value === undefined) return fallback;
  const n = /^[1-9][0-9]{0,15}$/.test(value) ? Number(value) : NaN;
  return Number.isSafeInteger(n) ? n : invalid(name);
}

function port(env: Env, fallback: number): number {
  const n = int(env, 'PORT', fallback);
  return n <= 65535 ? n : invalid('PORT');
}

/** A canonical origin: `new URL(v).origin === v` (no path, trailing slash, userinfo or default port). */
function origin(env: Env, name: string): string {
  const value = env[name];
  try {
    const url = new URL(value as string);
    if ((url.protocol === 'http:' || url.protocol === 'https:') && url.origin === value) return url.origin;
  } catch {
    // fall through to the constant error
  }
  return invalid(name);
}

const ID = /^[A-Za-z0-9_-]{1,32}$/;
const KID = /^[A-Za-z0-9_.-]{1,128}$/;
const SEALED = /^v1\.[A-Za-z0-9_.-]{1,16384}$/;
const BASE64URL_32 = /^[A-Za-z0-9_-]{43}$/;
// Lowercase identifier (no quoting surprises); never a built-in role or the default superuser.
const ROLE = /^(?!pg_)(?!postgres$)[a-z_][a-z0-9_]{0,62}$/;
const ROLE_PASSWORD = /^[\x21-\x7e]{16,128}$/;

function resourceApiDbRole(env: Env): { resourceApiDbRole?: { name: string; password?: string } } {
  if (env.RESOURCE_API_DB_ROLE === undefined) {
    return env.RESOURCE_API_DB_PASSWORD === undefined ? {} : invalid('RESOURCE_API_DB_PASSWORD');
  }
  if (env.DATABASE_URL === undefined) invalid('RESOURCE_API_DB_ROLE');
  const name = text(env, 'RESOURCE_API_DB_ROLE', ROLE);
  return env.RESOURCE_API_DB_PASSWORD === undefined
    ? { resourceApiDbRole: { name } }
    : { resourceApiDbRole: { name, password: text(env, 'RESOURCE_API_DB_PASSWORD', ROLE_PASSWORD) } };
}

export function loadAuthServerConfig(env: Env): AuthServerConfig {
  const kek = Buffer.from(text(env, 'KEK', BASE64URL_32), 'base64url');
  if (kek.byteLength !== 32) invalid('KEK');
  const activeKid = text(env, 'SIGNING_KEY_ACTIVE_KID', KID);
  const nextKid = text(env, 'SIGNING_KEY_NEXT_KID', KID);
  if (activeKid === nextKid) invalid('SIGNING_KEY_NEXT_KID');
  const hibp = env.HIBP;
  if (hibp !== undefined && hibp !== '1' && hibp !== '0') invalid('HIBP');

  return {
    port: port(env, 3000),
    issuer: origin(env, 'ISSUER'),
    audience: text(env, 'AUDIENCE', /^[\x21-\x7e]{1,128}$/),
    webOrigin: origin(env, 'WEB_ORIGIN'),
    kek,
    kekId: text(env, 'KEK_ID', ID),
    sealedSigningKeys: {
      active: { kid: activeKid, sealed: text(env, 'SIGNING_KEY_ACTIVE_SEALED', SEALED) },
      next: { kid: nextKid, sealed: text(env, 'SIGNING_KEY_NEXT_SEALED', SEALED) },
    },
    sealedPepper: { id: text(env, 'PEPPER_ID', ID), sealed: text(env, 'PEPPER_SEALED', SEALED) },
    accessTtlSec: int(env, 'ACCESS_TTL_SEC', 300),
    refreshTtlSec: int(env, 'REFRESH_TTL_SEC', 86400),
    sessionMaxAgeSec: int(env, 'SESSION_MAX_AGE_SEC', 604800),
    hibp: hibp === '1',
    ...(env.DATABASE_URL === undefined
      ? {}
      : { databaseUrl: text(env, 'DATABASE_URL', /^postgres(ql)?:\/\/\S+$/) }),
    ...resourceApiDbRole(env),
    loginLimit: { limit: int(env, 'LOGIN_LIMIT', 5), ttlMs: int(env, 'LOGIN_TTL_MS', 60000) },
    accountLoginLimit: {
      limit: int(env, 'LOGIN_ACCOUNT_LIMIT', 10),
      ttlMs: int(env, 'LOGIN_ACCOUNT_TTL_MS', 900000),
    },
    rotateMinIntervalSec: int(env, 'ROTATE_MIN_INTERVAL_SEC', 900),
  };
}
