-- FEAT-041: challenges a logged-in person signs to bind an SSH signing key.
-- A challenge is spent on its first use (used_at), valid or not. The user_id column puts the
-- table under delete_user. Additive and safe to run twice (ADR-0030). Runs in schema
-- sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS key_challenges (
  id          uuid PRIMARY KEY,
  user_id     text NOT NULL,
  kind        text NOT NULL,              -- ssh (gpg later)
  message     text NOT NULL,              -- the exact bytes the key signs
  issued_at   timestamptz NOT NULL,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz NULL
);
CREATE INDEX IF NOT EXISTS key_challenges_by_user ON key_challenges (user_id, issued_at);
