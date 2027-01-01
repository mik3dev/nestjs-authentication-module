-- Example schema. Times are epoch milliseconds as double precision: exact for integers up to 2^53
-- and for the fractional ms the store contract allows (a bigint / integer column would reject them).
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
  expires_at        double precision NOT NULL,
  family_expires_at double precision,
  session           json,             -- (json, not jsonb: keeps \u0000 in claims) cleared on consume (the row becomes a slim marker)
  consumed_at       double precision
);
-- Kept when the token is used, unlike the session: refresh checks the client of a used token too.
-- ALTER, not a line above, so that a table made by an older version gets it as well. It locks the
-- table for a moment at every boot: a busy app runs it once, as a migration.
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS client_id text;
CREATE INDEX IF NOT EXISTS refresh_tokens_subject_idx ON refresh_tokens (subject);
-- revokeFamily and the tombstone cleanup below look rows up by family.
CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family_id);

CREATE TABLE IF NOT EXISTS revoked_families (
  family_id text PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS revoked_jtis (
  jti        text PRIMARY KEY,
  expires_at double precision NOT NULL
);

-- Pruning (not automated in this example). Run periodically, e.g. from cron / pg_cron, with
-- now_ms = extract(epoch from now()) * 1000:
--   DELETE FROM revoked_jtis WHERE expires_at <= now_ms;
--   -- A family goes as a whole, 5 min after its last token has expired: its used tokens are how a
--   -- replay is noticed while a thief may hold a live one. The 5 min are for a refresh under way: the
--   -- last token was used just before it expired, and the next one is not saved yet (versions before
--   -- 1.0.1, and later ones when `find` does not answer like `consume`):
--   DELETE FROM refresh_tokens t
--    WHERE t.expires_at <= now_ms - 300000
--      AND NOT EXISTS (SELECT 1 FROM refresh_tokens r
--                       WHERE r.family_id = t.family_id AND r.expires_at > now_ms - 300000);
-- Caveat: do NOT delete revoked_families rows while any of their tokens may still be saved or
-- consumed; delete a tombstone only once no refresh_tokens row of that family remains and the
-- family's longest possible lifetime (sessionMaxAge / refresh TTL) has passed.
