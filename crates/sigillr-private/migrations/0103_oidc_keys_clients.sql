-- FEAT-018: the OIDC provider's signing keys (private halves sealed, never in git) and the
-- clients registered through Dynamic Client Registration (operator clients live in config).
-- Additive and safe to run twice (B-066, B-074). Runs in schema sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS oidc_signing_keys (
  kid            text PRIMARY KEY,        -- RFC 7638 JWK thumbprint, base64url
  alg            text NOT NULL,           -- ES256 | RS256
  public_jwk     jsonb NOT NULL,
  private_sealed bytea NULL,              -- null once retired: the private half is erased
  seal_scheme    text NULL,               -- local-aesgcm-v1 | transit-v1
  created_at     timestamptz NOT NULL,
  publish_at     timestamptz NOT NULL,    -- appears in JWKS from here
  sign_from      timestamptz NOT NULL,
  sign_until     timestamptz NOT NULL,
  retire_at      timestamptz NOT NULL,    -- leaves JWKS here
  compromised_at timestamptz NULL
);
CREATE TABLE IF NOT EXISTS oidc_clients (  -- clients registered through DCR; operator clients live in config
  client_id        text PRIMARY KEY,
  client_type      text NOT NULL,         -- confidential | public
  metadata         jsonb NOT NULL,        -- the validated RFC 7591 metadata
  initial_token_id text NOT NULL,         -- first 8 hex of the initial access token's hash, for audit
  registered_at    timestamptz NOT NULL,
  disabled_at      timestamptz NULL
);
