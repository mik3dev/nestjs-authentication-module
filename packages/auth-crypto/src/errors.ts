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
