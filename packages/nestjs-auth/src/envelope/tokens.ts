/**
 * DI token for the frozen `Envelope` built by `EnvelopeModule`. Exported (unlike the other
 * tokens): apps inject it, e.g. `inject: [ENVELOPE]` in another module's `registerAsync`.
 */
export const ENVELOPE: unique symbol = Symbol('ENVELOPE');
/** Internal DI token for the envelope options; read only by the `ENVELOPE` factory, never exported. */
export const ENVELOPE_MODULE_OPTIONS = Symbol('ENVELOPE_MODULE_OPTIONS');
