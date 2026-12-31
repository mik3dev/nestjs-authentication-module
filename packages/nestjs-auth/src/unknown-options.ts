/** Shorter than a base64url private key, so key material used as a name by mistake is not printed. */
const PRINTABLE_NAME = /^[A-Za-z_$][\w$]{0,31}$/;

/**
 * First own key of a plain options object outside `known`: a mistyped option would otherwise be
 * ignored in silence. A class instance is not checked, since a config class may keep fields of its own.
 */
export function findUnknownOption(options: object, known: object): PropertyKey | undefined {
  const proto = Object.getPrototypeOf(options) as object | null;
  if (proto !== null && Object.getPrototypeOf(proto) !== null) return undefined;
  return Reflect.ownKeys(options).find(key => !Object.hasOwn(known, key));
}

/** False for a primitive, `null`, a function or an array, whose values would be ignored in silence. */
export function isOptionsObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** ` "<name>"` for a message, or nothing when it does not look like an option name. */
export function quoteOption(name: PropertyKey): string {
  return typeof name === 'string' && PRINTABLE_NAME.test(name) ? ` "${name}"` : '';
}
