import type { ExpiresIn } from '@mik3dev/auth-crypto';

/**
 * The exact timespan grammar jose parses (single optional space, no surrounding whitespace),
 * without signs or "ago"/"from now": lifetimes are always in the future. Digit-only strings
 * are rejected on purpose (they meant milliseconds in jsonwebtoken).
 */
export const TIMESPAN =
  /^(\d+|\d+\.\d+) ?(?:seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)$/i;

// jose unit values, keyed by the first letter of the (case-insensitive) unit.
const UNIT_SECONDS: Readonly<Record<string, number>> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86_400,
  w: 604_800,
  y: 31_557_600,
};

/**
 * Converts an `ExpiresIn` (whole seconds or a jose timespan like "15m") to whole seconds,
 * flooring fractions. Accepts exactly what the options validation accepts.
 * @throws Error('invalid duration') for anything else, including zero and negatives.
 */
export function toSeconds(value: ExpiresIn): number {
  if (typeof value === 'number') {
    if (Number.isSafeInteger(value) && value > 0) return value;
    throw new Error('invalid duration');
  }
  const match = TIMESPAN.exec(value);
  if (match === null) throw new Error('invalid duration');
  const amount = Number.parseFloat(match[1]);
  const unit = UNIT_SECONDS[value.slice(match[1].length).trim()[0].toLowerCase()];
  const seconds = Math.floor(amount * unit);
  if (!(amount > 0) || !Number.isSafeInteger(seconds) || seconds < 1) {
    throw new Error('invalid duration');
  }
  return seconds;
}
