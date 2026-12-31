import { KeyError } from './errors';

/** Shorter than a base64url private key, so key material used as a name by mistake is not printed. */
const PRINTABLE_NAME = /^[A-Za-z_$][\w$]{0,31}$/;

/**
 * Throws `KeyError` (`unknown <what> "<name>"`) when a plain options object has an own key outside
 * `known`: a mistyped option would otherwise be ignored in silence. A class instance is not checked,
 * since it may keep fields of its own (a database row, a config class). Anything but an object is
 * refused too: a list or a string has none of the options, so every default would apply in silence.
 */
export function assertKnownOptions(options: object, known: object, what = 'option'): void {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new KeyError(`${what}s must be an object`);
  }
  const proto = Object.getPrototypeOf(options) as object | null;
  if (proto !== null && Object.getPrototypeOf(proto) !== null) return;
  const unknown = Reflect.ownKeys(options).find(key => !Object.hasOwn(known, key));
  if (unknown === undefined) return;
  const printable = typeof unknown === 'string' && PRINTABLE_NAME.test(unknown);
  throw new KeyError(`unknown ${what}${printable ? ` "${unknown}"` : ''}`);
}
