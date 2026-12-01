-- FEAT-028: the back-channel logout outbox. One pending row per (user, client); rows hold ids and
-- a status code, never a token. Additive and safe to run twice (B-066, B-074).
CREATE TABLE IF NOT EXISTS logout_outbox (
  id uuid PRIMARY KEY, user_id text NOT NULL, client_id text NOT NULL, reason text NOT NULL,
  created_at timestamptz NOT NULL, attempts int NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL, delivered_at timestamptz NULL,
  failed_at timestamptz NULL, last_status int NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS logout_outbox_pending ON logout_outbox (user_id, client_id)
  WHERE delivered_at IS NULL AND failed_at IS NULL;
CREATE INDEX IF NOT EXISTS logout_outbox_due ON logout_outbox (next_attempt_at)
  WHERE delivered_at IS NULL AND failed_at IS NULL;
