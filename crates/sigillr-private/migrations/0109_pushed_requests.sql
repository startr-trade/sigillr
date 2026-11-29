-- FTR-009: pushed authorisation requests (RFC 9126). The pushed parameters, kept until used or
-- expired; the reference is stored only as its SHA-256. No user_id: nobody is logged in when a
-- request is pushed. Additive and safe to run twice (B-066, B-074). Runs in schema sigillr_private.
CREATE TABLE IF NOT EXISTS oidc_pushed_requests (
  ref_hash   bytea PRIMARY KEY CHECK (octet_length(ref_hash) = 32),
  client_id  text NOT NULL,
  params     jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz NULL
);
CREATE INDEX IF NOT EXISTS oidc_pushed_requests_pending
  ON oidc_pushed_requests (client_id, expires_at) WHERE used_at IS NULL;
