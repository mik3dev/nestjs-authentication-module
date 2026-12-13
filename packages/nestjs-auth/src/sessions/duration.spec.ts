import { describe, expect, it } from 'vitest';
import { toSeconds } from './duration';

describe('toSeconds', () => {
  it('passes whole seconds through', () => {
    expect(toSeconds(900)).toBe(900);
  });

  it.each([
    ['15m', 900],
    ['7d', 604800],
    ['1y', 31557600],
    ['1.5h', 5400],
    ['2 weeks', 1209600],
    ['30 secs', 30],
    ['1.5s', 1],
  ])('parses %s', (input, expected) => {
    expect(toSeconds(input)).toBe(expected);
  });

  it.each(['nope', '', '0m', '15', '-5m', '5m ago', 0, -1, 1.5, Number.NaN])(
    'throws on %j',
    input => {
      expect(() => toSeconds(input)).toThrow('invalid duration');
    },
  );
});
