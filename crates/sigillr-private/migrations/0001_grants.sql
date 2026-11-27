-- FEAT-014: grants (the consent) and refresh tokens, kept only as SHA-256 hashes.
-- Additive and safe to run twice (B-066, B-074). Runs in schema sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS grants (
  id             uuid PRIMARY KEY,
  user_id        text        NOT NULL,
  client_id      text        NOT NULL,
  scopes         text[]      NOT NULL,          -- the consent: what the person approved
  login_key      text        NOT NULL,          -- fingerprint of the certificate key used at login ("sha256:<hex>")
  consented_at   timestamptz NOT NULL,
  last_used_at   timestamptz NOT NULL,          -- creation or last refresh (idle limit)
  expires_at     timestamptz NOT NULL,          -- set by the caller: min(created + absolute limit, certificate not_after)
  revoked_at     timestamptz NULL,
  revoked_reason text        NULL               -- user | superseded | key_revoked | ca_revoked | token_reuse | idle | identity_disabled | signing_key_compromised
);
CREATE INDEX IF NOT EXISTS grants_by_user     ON grants (user_id);
CREATE INDEX IF NOT EXISTS grants_live_by_key ON grants (login_key) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS refresh_tokens (
  hash        bytea PRIMARY KEY CHECK (octet_length(hash) = 32),   -- SHA-256 of the token; never the token
  grant_id    uuid        NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
  issued_at   timestamptz NOT NULL,
  used_at     timestamptz NULL,
  replaced_by bytea       NULL
);
CREATE INDEX IF NOT EXISTS refresh_tokens_by_grant ON refresh_tokens (grant_id);
