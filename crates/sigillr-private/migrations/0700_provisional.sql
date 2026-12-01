-- FTR-022: provisional registrations, held unpublished until a later login or a second key
-- publishes them, and the reserved names of used registrations that expired. A provisional row
-- has a user_id, so delete_user removes it; reserved_names holds name hashes only and is kept
-- on purpose. Additive and safe to run twice (ADR-0030). Runs in schema sigillr_private
-- (search_path).
CREATE TABLE IF NOT EXISTS provisional_identities (
  user_id        text PRIMARY KEY,
  kind           text NOT NULL,
  pseudonym      text NULL,
  tags           text[] NOT NULL DEFAULT '{}',
  fingerprint    text NOT NULL UNIQUE,
  key            jsonb NOT NULL,
  notice_version integer NOT NULL,
  notice_sha256  text NOT NULL,
  created_at     timestamptz NOT NULL,
  confirmable_at timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  used           boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS provisional_expiry ON provisional_identities (expires_at);
CREATE TABLE IF NOT EXISTS reserved_names (
  name_sha256 bytea PRIMARY KEY CHECK (octet_length(name_sha256) = 32),
  reserved_on date NOT NULL
);
