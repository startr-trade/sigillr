-- FTR-022: binding ends, validity ends, parking candidates and parked tombstones. Block 0700 to
-- 0709 is this item's. Append-only once released (HASHES).
ALTER TABLE keys ADD COLUMN binding_until timestamptz NULL;   -- binding_end with the policy
ALTER TABLE keys ADD COLUMN valid_until   timestamptz NULL;   -- NULL: no end
ALTER TABLE identities ADD COLUMN valid_until timestamptz NULL; -- latest of its keys; NULL: one has no end
CREATE INDEX identities_park ON identities (valid_until) WHERE status = 'active' AND valid_until IS NOT NULL;
CREATE TABLE parked (
  user_id text PRIMARY KEY, kind text NOT NULL, proofing text NOT NULL,
  parked_at timestamptz NOT NULL, no_valid_key_since timestamptz NOT NULL, parked_from text NOT NULL,
  last_op integer NOT NULL, pending_recovery jsonb NULL);
CREATE TABLE parked_keys (
  fingerprint text PRIMARY KEY, user_id text NOT NULL REFERENCES parked (user_id) ON DELETE CASCADE,
  key_type text NOT NULL, usage text NOT NULL, algorithm text NOT NULL,
  not_before timestamptz NOT NULL, not_after timestamptz NULL, binding_until timestamptz NULL,
  issuer jsonb NOT NULL, status text NOT NULL, revoked jsonb NULL);
CREATE INDEX parked_keys_user ON parked_keys (user_id);
