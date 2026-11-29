-- FEAT-034: renewing the second factor with the certificate. Private store only; nothing goes to git.
-- The pending renewal holds the new TOTP secret only sealed by the KMS and the new recovery codes
-- only as Argon2id PHC strings. The op outbox holds operations still to commit to the registry;
-- its payload holds no secret. Additive and safe to run twice (B-066, B-074). Every table has a
-- user_id column, so delete_user removes all of it at disable (FEAT-036).
CREATE TABLE IF NOT EXISTS second_factor_renewal (     -- new factors shown but not yet confirmed
  user_id text PRIMARY KEY, totp_secret_ct bytea NOT NULL, totp_key_id text NOT NULL,
  recovery_phc text[] NOT NULL,                       -- 10 Argon2id PHC strings, slot order
  created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL );
CREATE TABLE IF NOT EXISTS op_outbox (
  id uuid PRIMARY KEY, user_id text NOT NULL, kind text NOT NULL, payload jsonb NOT NULL,
  created_at timestamptz NOT NULL, committed_at timestamptz NULL, attempts int NOT NULL DEFAULT 0 );
CREATE INDEX IF NOT EXISTS op_outbox_pending ON op_outbox (created_at) WHERE committed_at IS NULL;
CREATE TABLE IF NOT EXISTS second_factor_renewal_starts (   -- one row per begin, for the hourly limit
  user_id text NOT NULL, started_at timestamptz NOT NULL );
CREATE INDEX IF NOT EXISTS second_factor_renewal_starts_by_user ON second_factor_renewal_starts (user_id, started_at);
