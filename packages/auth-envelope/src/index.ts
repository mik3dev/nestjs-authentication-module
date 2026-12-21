/**
 * Envelope encryption (AES-256-GCM) with AES-KW or X-Wing key-encryption keys. Needs Node >= 24.7.0 with OpenSSL >= 3.5.
 *
 * @module @mik3dev/auth-envelope
 */
export { createEnvelope } from './envelope';
export type { Envelope, EnvelopeOptions } from './envelope';
export { generateKek } from './kek';
export type { KekInput } from './kek';
export { EnvelopeError } from './errors';
