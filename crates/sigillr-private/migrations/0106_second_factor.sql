-- FEAT-032: the second factor (TOTP and recovery codes). Private store only; nothing goes to git.
-- TOTP secrets are stored only sealed by the KMS; recovery codes only as Argon2id PHC strings.
-- Additive and safe to run twice (B-066, B-074). Runs in schema sigillr_private (search_path).
-- Every table has a user_id column, so delete_user removes all of it at disable (FEAT-036).
CREATE TABLE IF NOT EXISTS second_factor (            -- the live factor
  user_id         text PRIMARY KEY,
  totp_secret_ct  bytea NOT NULL,                     -- sealed by the KMS, never plaintext
  totp_key_id     text NOT NULL,                      -- sealer scheme and key reference, e.g. "transit-v1:transit/sigillr-totp"
  totp_last_step  bigint NULL,                        -- the last accepted time step, against replay
  generation      int NOT NULL DEFAULT 1,             -- FEAT-034 increments it
  enrolled_at     timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS second_factor_enrolment (  -- a secret shown but not yet confirmed
  user_id text PRIMARY KEY, totp_secret_ct bytea NOT NULL, totp_key_id text NOT NULL,
  created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
  user_id text NOT NULL, slot smallint NOT NULL,       -- 0..9
  phc     text NOT NULL,                               -- Argon2id PHC string, never the code
  used_at timestamptz NULL,
  PRIMARY KEY (user_id, slot)
);
CREATE TABLE IF NOT EXISTS second_factor_attempts (
  subject text PRIMARY KEY,                            -- "user:<user_id>"; FEAT-033 adds "recovery:<user_id>"
  user_id text NOT NULL,                               -- for deletion at disable
  failures int NOT NULL, window_started_at timestamptz NOT NULL,
  locked_until timestamptz NULL
);
