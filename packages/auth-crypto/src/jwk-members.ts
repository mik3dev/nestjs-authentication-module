/** Members copied into a public JWK; everything else is dropped. */
export const PUBLIC_MEMBERS = ['kty', 'alg', 'crv', 'x', 'y', 'n', 'e', 'pub'] as const;

/** Members that mean a JWK carries private or secret key material. */
export const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'] as const;
