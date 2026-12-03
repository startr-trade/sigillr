-- FTR-030: the proof behind a verified proofing level (basis, basis_ref, verified_at,
-- expires_at), as JSON; NULL for a self-asserted identity. Additive; the index is rebuilt from
-- the registry, which reads it from identity.yaml.
ALTER TABLE identities ADD COLUMN IF NOT EXISTS proof jsonb NULL;
