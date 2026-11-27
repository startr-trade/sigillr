-- FEAT-012: the identities and keys projection. Applied into a fresh build schema with
-- search_path set to it, so names are unqualified. Append-only once released (HASHES).
CREATE TABLE index_meta (
  singleton     boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  schema_hash   text        NOT NULL,
  commit        text        NOT NULL,
  built_from    text        NOT NULL,
  built_at      timestamptz NOT NULL,
  build_seconds double precision NOT NULL,
  applied_at    timestamptz NOT NULL
);
CREATE TABLE identities (
  user_id          text PRIMARY KEY,
  kind             text NOT NULL,
  pseudonym        text NULL,
  nip05_pubkey     text NULL,
  tags             text[] NOT NULL,
  proofing         text NOT NULL,
  status           text NOT NULL,
  nip05            boolean NOT NULL,
  members          text[] NOT NULL,
  created          timestamptz NOT NULL,
  pending_recovery jsonb NULL
);
CREATE TABLE keys (
  fingerprint    text PRIMARY KEY,
  user_id        text NOT NULL REFERENCES identities (user_id) ON DELETE CASCADE,
  key_type       text NOT NULL,
  usage          text NOT NULL,
  algorithm      text NOT NULL,
  public_key     text NOT NULL,
  not_before     timestamptz NOT NULL,
  not_after      timestamptz NULL,
  subkeys        text[] NOT NULL,
  issuer         jsonb NOT NULL,
  status         text NOT NULL,
  bound_at       timestamptz NOT NULL,
  bound_op       integer NOT NULL,
  revoked        jsonb NULL
);
CREATE INDEX keys_by_user ON keys (user_id);
