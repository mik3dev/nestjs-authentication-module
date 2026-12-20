import { decodeCanonical, encodedLength } from './base64url';
import {
  AES_KW_WRAPPED_BYTES,
  ID_RE,
  IV_BYTES,
  MAX_ID_LENGTH,
  MAX_PLAINTEXT_BYTES,
  TAG_BYTES,
  XWING_CIPHERTEXT_BYTES,
} from './constants';

export type SealedMode = 'aes-kw' | 'xwing';

export interface SealedParts {
  readonly mode: SealedMode;
  readonly kid: string;
  readonly wrapped: Buffer;
  readonly iv: Buffer;
  readonly ct: Buffer;
}

const VERSION = 'v1';
const FIELD_COUNT = 6;
const WRAPPED_BYTES: Readonly<Record<SealedMode, number>> = {
  'aes-kw': AES_KW_WRAPPED_BYTES,
  xwing: XWING_CIPHERTEXT_BYTES + AES_KW_WRAPPED_BYTES,
};
const MIN_CT_BYTES = 1 + TAG_BYTES;
const MAX_CT_BYTES = MAX_PLAINTEXT_BYTES + TAG_BYTES;

/** Exact length of an xwing value with a 65536 B plaintext and a 32-char kid. */
export const MAX_SEALED_LENGTH: number =
  `${VERSION}.xwing.`.length +
  MAX_ID_LENGTH +
  1 +
  encodedLength(WRAPPED_BYTES.xwing) +
  1 +
  encodedLength(IV_BYTES) +
  1 +
  encodedLength(MAX_CT_BYTES);

const isMode = (v: string): v is SealedMode => v === 'aes-kw' || v === 'xwing';

/** `v1.<mode>.<kid>.<wrapped>.<iv>.<ct>`. Trusts its input (the caller built the parts). */
export function serialize(p: SealedParts): string {
  return `${aadPrefix(p)}.${p.iv.toString('base64url')}.${p.ct.toString('base64url')}`;
}

function aadPrefix(p: Pick<SealedParts, 'mode' | 'kid' | 'wrapped'>): string {
  return `${VERSION}.${p.mode}.${p.kid}.${p.wrapped.toString('base64url')}`;
}

/** Strict parse; returns `undefined` for anything not a canonical v1 value. Never throws. */
export function parse(sealed: unknown): SealedParts | undefined {
  if (typeof sealed !== 'string' || sealed.length > MAX_SEALED_LENGTH) return undefined;
  const f = sealed.split('.');
  if (f.length !== FIELD_COUNT) return undefined;
  const [version, mode, kid, wrappedB64, ivB64, ctB64] = f as [
    string,
    string,
    string,
    string,
    string,
    string,
  ];
  if (version !== VERSION || !isMode(mode) || !ID_RE.test(kid)) return undefined;
  const wrapped = decodeCanonical(wrappedB64, WRAPPED_BYTES[mode]);
  const iv = decodeCanonical(ivB64, IV_BYTES);
  const ct = decodeCanonical(ctB64, MIN_CT_BYTES, MAX_CT_BYTES);
  if (!wrapped || !iv || !ct) return undefined;
  return { mode, kid, wrapped, iv, ct };
}

/** AAD: UTF-8 of the first four serialized fields, 0x00, UTF-8 of `context` (not validated here). */
export function aadFor(p: Pick<SealedParts, 'mode' | 'kid' | 'wrapped'>, context: string): Buffer {
  return Buffer.concat([
    Buffer.from(aadPrefix(p), 'utf8'),
    Buffer.from([0]),
    Buffer.from(context, 'utf8'),
  ]);
}
