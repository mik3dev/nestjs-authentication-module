-- Example schema. Times are epoch milliseconds (bigint), like the library's `now` values.
-- Applied idempotently at boot by migrate().

CREATE TABLE IF NOT EXISTS users (
  id            text PRIMARY KEY,
  email         text NOT NULL UNIQUE, -- stored normalized (trim + lowercase)
  password_hash text NOT NULL,
  roles         text[] NOT NULL DEFAULT '{}',
  scopes        text[] NOT NULL DEFAULT '{}',
  banned        boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash        text PRIMARY KEY, -- SHA-256 hex of the token; the token itself is never stored
  family_id         text NOT NULL,
  subject           text NOT NULL,
  expires_at        bigint NOT NULL,
  family_expires_at bigint,
  session           jsonb,            -- cleared on consume (the row becomes a slim marker)
  consumed_at       bigint
);
CREATE INDEX IF NOT EXISTS refresh_tokens_subject_idx ON refresh_tokens (subject);

CREATE TABLE IF NOT EXISTS revoked_families (
  family_id text PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS revoked_jtis (
  jti        text PRIMARY KEY,
  expires_at bigint NOT NULL
);
