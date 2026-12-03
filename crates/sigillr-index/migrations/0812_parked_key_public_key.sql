-- FTR-022 T17: a parked identity's keys keep their public key (decided on 2026-12-01). The index
-- is rebuilt from the registry; rows written before this carry an empty key until then.
ALTER TABLE parked_keys ADD COLUMN public_key text NOT NULL DEFAULT '';
ALTER TABLE parked_keys ALTER COLUMN public_key DROP DEFAULT;
