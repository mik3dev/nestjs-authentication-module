// Shared by the /envelope and /password entries (a shared chunk): it must not import any peer.

/**
 * %TypedArray%.prototype[Symbol.toStringTag] getter, captured at load. It reads the internal
 * [[TypedArrayName]] slot, so a Uint8Array from another realm (vm, worker-transferred) counts,
 * and a spoofed prototype, an own toStringTag, a Proxy or a DataView does not; no user code runs.
 */
const typedArrayName = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype) as object,
  Symbol.toStringTag,
)?.get as () => unknown;

/** Captured at load: a later replacement of `Uint8Array.prototype.fill` is never called. */
const fill = Uint8Array.prototype.fill;

/** Own data or accessor value of `key` (inherited = absent); may throw (getter / Proxy trap). */
const ownValue = (o: unknown, key: string): unknown =>
  typeof o === 'object' && o !== null && Object.hasOwn(o, key)
    ? (o as Record<string, unknown>)[key]
    : undefined;

/** Zeroes `value` when it is a real Uint8Array (Buffer included, any realm); never throws. */
function zeroBytes(value: unknown): void {
  try {
    if (Reflect.apply(typedArrayName, value, []) === 'Uint8Array') Reflect.apply(fill, value, [0]);
  } catch {
    // Detached buffer or similar: nothing to zero.
  }
}

/**
 * Best effort: follows `path` (own properties) from `root` to a list, then zeroes the byte-array
 * `fields` (own properties) of each entry. It re-reads every value: a getter or Proxy may return
 * other objects than the consumer saw, and those cannot be reached. Never throws, so it cannot
 * mask the boot result.
 */
export function zeroSecretFields(
  root: unknown,
  path: readonly string[],
  fields: readonly string[],
): void {
  let entries: unknown[];
  try {
    let list: unknown = root;
    for (let i = 0; i < path.length; i++) list = ownValue(list, path[i] as string);
    if (!Array.isArray(list)) return;
    entries = Array.from(list as unknown[]);
  } catch {
    return;
  }
  // Index loops: no reliance on a (pollutable) array iterator.
  for (let i = 0; i < entries.length; i++) {
    for (let j = 0; j < fields.length; j++) {
      try {
        zeroBytes(ownValue(entries[i], fields[j] as string));
      } catch {
        // A throwing getter on one field must not stop the others.
      }
    }
  }
}
