export interface PhcHash {
  m: number;
  t: number;
  p: number;
  pv?: string;
  salt: Buffer;
  tag: Buffer;
}

export interface PhcLimits {
  maxM: number;
  maxT: number;
}

const MAX_LENGTH = 512;
const INT = '(0|[1-9][0-9]{0,9})';
const B64 = '([A-Za-z0-9+/]{1,128})';
const PHC_RE = new RegExp(
  `^\\$argon2id\\$v=19\\$m=${INT},t=${INT},p=${INT}(?:,pv=([A-Za-z0-9_-]{1,32}))?\\$${B64}\\$${B64}$`,
);

const strip = (b: Buffer): string => b.toString('base64').replace(/=+$/, '');

function decodeCanonical(s: string, min: number, max: number): Buffer | undefined {
  const buf = Buffer.from(s, 'base64');
  if (buf.length < min || buf.length > max) return undefined;
  return strip(buf) === s ? buf : undefined;
}

export function formatPhc(h: PhcHash): string {
  const pv = h.pv === undefined ? '' : `,pv=${h.pv}`;
  return `$argon2id$v=19$m=${h.m},t=${h.t},p=${h.p}${pv}$${strip(h.salt)}$${strip(h.tag)}`;
}

/** Strict parse; returns undefined (never throws) for anything not exactly our format and bounds. */
export function parsePhc(s: unknown, limits: PhcLimits): PhcHash | undefined {
  try {
    if (typeof s !== 'string' || s.length > MAX_LENGTH) return undefined;
    const match = PHC_RE.exec(s);
    if (!match) return undefined;
    const m = Number(match[1]);
    const t = Number(match[2]);
    const p = Number(match[3]);
    if (t < 1 || t > limits.maxT) return undefined;
    if (p < 1 || p > 16) return undefined;
    if (m < 8 * p || m > limits.maxM) return undefined;
    const salt = decodeCanonical(match[5] as string, 8, 64);
    const tag = decodeCanonical(match[6] as string, 16, 64);
    if (!salt || !tag) return undefined;
    // `pv` is always an own property, so a polluted Object.prototype.pv is never read instead.
    return { m, t, p, pv: match[4], salt, tag };
  } catch {
    return undefined;
  }
}
