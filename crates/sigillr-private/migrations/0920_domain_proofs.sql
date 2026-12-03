-- FTR-030: an organisation's domain proof. Private store only: the challenge token and the
-- check state never go to git, so a failing check commits nothing. One row per organisation;
-- delete_user removes it (by `org`) when the organisation is disabled. One verified
-- organisation per domain (the partial unique index).
CREATE TABLE IF NOT EXISTS domain_proofs (
  org             text PRIMARY KEY,            -- the organisation's user_id; delete_user removes the row
  domain          text NOT NULL,
  token           text NOT NULL,
  state           text NOT NULL CHECK (state IN ('pending','verified')),
  created_at      timestamptz NOT NULL,
  verified_at     timestamptz NULL,
  expires_at      timestamptz NULL,
  last_checked_at timestamptz NULL,
  last_ok_at      timestamptz NULL,
  failing_since   timestamptz NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS domain_proofs_one_verified ON domain_proofs (domain) WHERE state = 'verified';
CREATE INDEX IF NOT EXISTS domain_proofs_due ON domain_proofs (state, last_checked_at);
