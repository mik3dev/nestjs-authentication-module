export type ResourceApiConfig = {
  port: number;
  issuer: string;
  audience: string;
  jwksUrl: string;
  devInsecureJwks: boolean;
  /** Postgres URL of the least-privilege reader role (`SELECT` on the issuer's `revoked_jtis`). */
  revocationDatabaseUrl?: string;
};

type Env = Readonly<Record<string, string | undefined>>;

// Errors name the variable only: never its value.
const invalid = (name: string): never => {
  throw new Error(`invalid config: ${name}`);
};

function origin(value: string | undefined, name: string): string {
  try {
    const url = new URL(value as string);
    if ((url.protocol === 'http:' || url.protocol === 'https:') && url.origin === value) return url.origin;
  } catch {
    // fall through to the constant error
  }
  return invalid(name);
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

export function loadResourceApiConfig(env: Env): ResourceApiConfig {
  const flag = env.DEV_INSECURE_JWKS;
  if (flag !== undefined && flag !== '1' && flag !== '0') invalid('DEV_INSECURE_JWKS');
  const devInsecureJwks = flag === '1';

  let jwks: URL | undefined;
  try {
    jwks = new URL(env.JWKS_URL as string);
  } catch {
    invalid('JWKS_URL');
  }
  const secure = jwks?.protocol === 'https:';
  // Plain http only to this machine: a leaked dev flag must not let a network MITM swap the keys.
  const loopbackHttp = jwks?.protocol === 'http:' && LOOPBACK.has(jwks.hostname);
  if (!jwks || jwks.username || jwks.password || !(secure || (devInsecureJwks && loopbackHttp))) {
    invalid('JWKS_URL');
  }

  const port = env.PORT === undefined ? 3001 : /^[1-9][0-9]{0,4}$/.test(env.PORT) ? Number(env.PORT) : NaN;
  if (!Number.isSafeInteger(port) || port > 65535) invalid('PORT');
  const audience = env.AUDIENCE;
  if (typeof audience !== 'string' || !/^[\x21-\x7e]{1,128}$/.test(audience)) invalid('AUDIENCE');
  // DATABASE_URL is the issuer's (owner) URL: refusing it keeps a shared shell from handing this
  // app issuer-equivalent database power. The reader role's URL has its own name.
  if (env.DATABASE_URL !== undefined) invalid('DATABASE_URL');
  const revocationDatabaseUrl = env.REVOCATION_DATABASE_URL;
  if (revocationDatabaseUrl !== undefined && !/^postgres(ql)?:\/\/\S+$/.test(revocationDatabaseUrl)) {
    invalid('REVOCATION_DATABASE_URL');
  }

  return {
    port,
    issuer: origin(env.ISSUER, 'ISSUER'),
    audience: audience as string,
    jwksUrl: (jwks as URL).href,
    devInsecureJwks,
    ...(revocationDatabaseUrl === undefined ? {} : { revocationDatabaseUrl }),
  };
}
