-- FEAT-030: the durable intent of a user's key revocation, written before the registry commit and
-- deleted once the key's grants are ended; it lets the key-revocation-resume job finish a revoke
-- that crashed between the two stores. Additive and safe to run twice (B-066, B-074).
CREATE TABLE IF NOT EXISTS pending_key_revocations (
  fingerprint text PRIMARY KEY, user_id text NOT NULL, created_at timestamptz NOT NULL
);
