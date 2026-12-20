/**
 * Awaits a `registerAsync` factory's return value without letting a hostile result throw a raw
 * error: reading `then` on a revoked Proxy (or through a throwing getter / trap) gives `invalid()`.
 * A throw or rejection of the factory itself propagates unchanged; an async factory whose promise
 * resolves to such a value rejects inside that promise, which is the factory's own rejection.
 */
export async function awaitFactoryResult(raw: unknown, invalid: () => never): Promise<unknown> {
  let then: unknown;
  try {
    if ((typeof raw !== 'object' && typeof raw !== 'function') || raw === null) return raw;
    then = Reflect.get(raw, 'then');
  } catch {
    return invalid();
  }
  return typeof then === 'function' ? await (raw as PromiseLike<unknown>) : raw;
}
