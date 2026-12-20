/**
 * DI token for the frozen `Envelope` built by `EnvelopeModule`. Exported (unlike the other
 * tokens): apps inject it, e.g. `inject: [ENVELOPE]` in another module's `registerAsync`.
 */
export const ENVELOPE: unique symbol = Symbol('ENVELOPE');
