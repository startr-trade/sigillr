-- FEAT-046: pending organisation invitations and the invite codes an organisation registers
-- with. Neither is ever published. In both tables the user_id column puts the rows under
-- delete_user (the invited person; the issuer). Only a code's SHA-256 is stored. Additive and
-- safe to run twice (ADR-0030). Runs in schema sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS org_invites (
  invite_id   uuid PRIMARY KEY,
  org         text NOT NULL,
  user_id     text NOT NULL,          -- the invited person
  created_at  timestamptz NOT NULL,
  expires_at  timestamptz NOT NULL,
  UNIQUE (org, user_id)
);
CREATE INDEX IF NOT EXISTS org_invites_by_user ON org_invites (user_id);
CREATE TABLE IF NOT EXISTS org_codes (
  code_id    uuid PRIMARY KEY,
  code_hash  bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),  -- SHA-256 of the code
  user_id    text NOT NULL,          -- the issuing identity
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz NULL,
  used_by    text NULL               -- the organisation registered with it
);
CREATE INDEX IF NOT EXISTS org_codes_by_issuer ON org_codes (user_id, created_at);
