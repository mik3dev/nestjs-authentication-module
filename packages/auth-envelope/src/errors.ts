export const OPEN_FAILED_MESSAGE = 'envelope open failed';

/** The only error `open` / `rewrap` throw for a bad, tampered, foreign or unopenable value. */
export class EnvelopeError extends Error {
  constructor() {
    super(OPEN_FAILED_MESSAGE);
    this.name = 'EnvelopeError';
  }
}
