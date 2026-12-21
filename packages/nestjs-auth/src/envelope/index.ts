/**
 * `EnvelopeModule`: envelope encryption as a Nest module (needs the optional peer `@mik3dev/auth-envelope`).
 *
 * @module @mik3dev/nestjs-auth/envelope
 */
export { EnvelopeModule, InjectEnvelope } from './envelope.module';
export type { EnvelopeModuleAsyncOptions } from './envelope.module';
export { ENVELOPE } from './tokens';
export { EnvelopeError } from '@mik3dev/auth-envelope';
export type { Envelope, EnvelopeOptions, KekInput } from '@mik3dev/auth-envelope';
