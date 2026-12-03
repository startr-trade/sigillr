-- FTR-036: why a membership ended and until when the organisation vouched for the member, and
-- the keys an organisation designates for its forge. Additive, safe to run twice, destroys
-- nothing; every column fills at the first rebuild from the registry. Append-only once released
-- (HASHES).
ALTER TABLE membership_history ADD COLUMN IF NOT EXISTS reason text NOT NULL DEFAULT 'removed'
  CHECK (reason IN ('left','removed','ended','for_cause'));
ALTER TABLE membership_history ADD COLUMN IF NOT EXISTS vouched_until timestamptz NULL;
CREATE INDEX IF NOT EXISTS membership_history_pair ON membership_history (org_user_id, member_user_id, to_at DESC);
ALTER TABLE keys ADD COLUMN IF NOT EXISTS forge_attestation boolean NOT NULL DEFAULT false;
