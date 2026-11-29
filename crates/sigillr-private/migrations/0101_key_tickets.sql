-- FEAT-016: key tickets, joining a new certificate's claim to the bound key's confirmation.
-- Codes are kept only as SHA-256 hashes. The user_id column puts the table under delete_user.
-- Additive and safe to run twice (B-066, B-074). Runs in schema sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS key_tickets (
  id            uuid PRIMARY KEY,
  user_id       text NOT NULL,
  code_hash     bytea NOT NULL UNIQUE,      -- SHA-256 of the ticket code, never the code
  created_by    text NOT NULL,              -- fingerprint of the bound key that created it
  created_at    timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  claim_attempts int NOT NULL DEFAULT 0,
  claimed_fp    text NULL,                  -- the new key, once claimed
  claimed_key   jsonb NULL,                 -- the key record above, for the new key
  state         text NOT NULL               -- open | claimed | confirmed | rejected | void
);
CREATE INDEX IF NOT EXISTS key_tickets_by_user ON key_tickets (user_id);
