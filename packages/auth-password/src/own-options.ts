/**
 * Validated own-property snapshot of an options object. Fails (through `fail`, which throws the
 * caller's constant message) on any own string or symbol key outside `allowed`, even one set to
 * `undefined`. Values are read as own properties only: an inherited value (Object.prototype, a
 * class getter) reads as absent. A throwing getter or Proxy trap fails the same way.
 */
export function readOwnOptions(
  o: object,
  allowed: ReadonlySet<PropertyKey>,
  fail: () => never,
): Record<string, unknown> {
  try {
    if (!Reflect.ownKeys(o).every((k) => allowed.has(k))) return fail();
    // Null prototype: an accessor or non-writable property on Object.prototype cannot
    // swallow, replace or block an assignment below.
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const k of allowed as ReadonlySet<string>) {
      out[k] = Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined;
    }
    return out;
  } catch {
    return fail();
  }
}

/** Array.isArray that fails through `fail` (the caller's constant message) on a revoked Proxy. */
export function isArray(value: unknown, fail: () => never): boolean {
  try {
    return Array.isArray(value);
  } catch {
    return fail();
  }
}
