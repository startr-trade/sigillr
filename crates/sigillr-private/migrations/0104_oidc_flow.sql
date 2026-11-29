-- FEAT-019: the authorisation code flow. Interactive authorisations awaiting the person's
-- decision, single-use codes (stored only as SHA-256 hashes), the access tokens issued, and the
-- single-use DPoP proof and client-assertion ids. Expired rows go with the hourly `oidc-gc` job.
-- Additive and safe to run twice (B-066, B-074). Runs in schema sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS oidc_auth_txns (        -- an interactive authorisation awaiting the person's decision
  id              text PRIMARY KEY,                -- 128-bit random, base64url
  key_fingerprint text NOT NULL,                   -- only the same certificate may finish it
  user_id         text NOT NULL,                   -- for delete_user
  request         jsonb NOT NULL,                  -- the validated AuthorizeRequest
  needs_otp       boolean NOT NULL,
  created_at      timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  used_at         timestamptz NULL
);
CREATE TABLE IF NOT EXISTS oidc_codes (
  code_hash     bytea PRIMARY KEY CHECK (octet_length(code_hash) = 32),  -- SHA-256 of the code, never the code
  client_id     text NOT NULL,
  redirect_uri  text NOT NULL,
  user_id       text NOT NULL,                     -- for delete_user
  scopes        text[] NOT NULL,
  nonce         text NULL,
  code_challenge text NOT NULL,
  auth_time     timestamptz NOT NULL,
  amr           text[] NOT NULL,
  acr           text NOT NULL,
  dpop_jkt      text NULL,
  resource      text NULL,
  login_key_fingerprint text NOT NULL,
  login_cert_not_after  timestamptz NOT NULL,
  created_at    timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  used_at       timestamptz NULL,
  grant_id      uuid NULL
);
CREATE TABLE IF NOT EXISTS access_tokens (
  jti        text PRIMARY KEY,
  grant_id   uuid NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
  client_id  text NOT NULL,
  kid        text NOT NULL,
  issued_at  timestamptz NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS access_tokens_by_grant ON access_tokens (grant_id);
CREATE TABLE IF NOT EXISTS oauth_replay (          -- DPoP proof and client-assertion jti, single use
  kind       text NOT NULL,                        -- dpop | assertion
  key        text NOT NULL,                        -- the DPoP key's jkt, or the client_id
  jti        text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (kind, key, jti)
);
