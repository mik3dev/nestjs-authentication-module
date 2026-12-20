// Single definitions of the sizes, patterns and messages shared across the package.

/** The one message for every invalid `createEnvelope` / keyring option. */
export const OPTIONS_ERROR = 'invalid envelope options';

/** Most KEKs in one keyring: far above any real rotation, and a bound on boot work. */
export const MAX_KEKS = 64;
/** Longest KEK id / sealed-value kid. */
export const MAX_ID_LENGTH = 32;
/** KEK id / kid: 1-32 base64url-alphabet characters. */
export const ID_RE = new RegExp(`^[A-Za-z0-9_-]{1,${MAX_ID_LENGTH}}$`);

/** AES-256 key size: the DEK, an aes-kw KEK and the X-Wing wrapping key. */
export const AES_KEY_BYTES = 32;
/** AES-256-GCM nonce. */
export const IV_BYTES = 12;
/** AES-256-GCM tag. */
export const TAG_BYTES = 16;
/** Largest plaintext `seal` accepts. */
export const MAX_PLAINTEXT_BYTES = 65536;
/** RFC 3394 output for a 32-byte DEK: the key plus one 8-byte semiblock. */
export const AES_KW_WRAPPED_BYTES = AES_KEY_BYTES + 8;

/** X-Wing seed (the secret key). */
export const XWING_SEED_BYTES = 32;
/** X25519 public key / shared secret. */
export const X25519_BYTES = 32;
/** ML-KEM-768 encapsulation key. */
export const MLKEM_PUBLIC_KEY_BYTES = 1184;
/** ML-KEM-768 ciphertext. */
export const MLKEM_CIPHERTEXT_BYTES = 1088;
/** X-Wing public key: ML-KEM-768 encapsulation key || X25519 public key (1216). */
export const XWING_PUBLIC_KEY_BYTES = MLKEM_PUBLIC_KEY_BYTES + X25519_BYTES;
/** X-Wing ciphertext: ML-KEM-768 ciphertext || X25519 ephemeral public key (1120). */
export const XWING_CIPHERTEXT_BYTES = MLKEM_CIPHERTEXT_BYTES + X25519_BYTES;
