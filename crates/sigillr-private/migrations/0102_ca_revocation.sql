-- FEAT-017: what a CA revocation check needs when no certificate is presented, and the last
-- answer shared by every replica. Additive and safe to run twice (B-066, B-074). Never published
-- (Q-4): the serial and the responder URLs live only here. Both tables carry user_id, so
-- delete_user removes their rows with the identity's other private data.
CREATE TABLE IF NOT EXISTS revocation_inputs (
  fingerprint    text        PRIMARY KEY,           -- "sha256:<hex>" of the certificate key
  user_id        text        NOT NULL,              -- for delete_user
  serial         bytea       NOT NULL,
  issuer_der     bytea       NOT NULL,              -- the issuing CA's certificate (a CA's, not a person's)
  ocsp_urls      text[]      NOT NULL,
  crl_urls       text[]      NOT NULL,
  cert_not_after timestamptz NOT NULL,
  created_at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS revocation_inputs_by_user ON revocation_inputs (user_id);
CREATE TABLE IF NOT EXISTS ca_status (
  fingerprint    text        PRIMARY KEY,
  user_id        text        NOT NULL,
  status         text        NOT NULL CHECK (status IN ('good', 'revoked', 'unknown')),
  source         text        NULL CHECK (source IN ('ocsp', 'crl', 'staple')),
  checked_at     timestamptz NOT NULL,
  fresh_until    timestamptz NULL,                  -- null: not reusable
  revoked_at     timestamptz NULL,
  reason         text        NULL                   -- RFC 5280 CRLReason name
);
CREATE INDEX IF NOT EXISTS ca_status_by_user ON ca_status (user_id);
