/** Key problems. The message names the field only and never contains key material. */
export class KeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyError';
  }
}

/** Any token rejection. Generic message on purpose; sanitized diagnostics ({ name, code, claim, reason }) are kept as `cause`. */
export class TokenError extends Error {
  constructor(options?: { cause?: unknown }) {
    super('Invalid token', options);
    this.name = 'TokenError';
  }
}

/**
 * The verification keys could not be read (a key store that throws, a JWKS that cannot be fetched), so
 * the token was not checked. Not a `TokenError`: the token may be good, and the same one may pass later.
 * Never accept it meanwhile. `cause` is only `{ name }`: `KeyResolutionError` or `JwksUnavailable`.
 */
export class KeysUnavailableError extends Error {
  constructor(options?: { cause?: unknown }) {
    super('Verification keys unavailable', options);
    this.name = 'KeysUnavailableError';
  }
}
