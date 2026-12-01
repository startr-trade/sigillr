-- FEAT-036: the pending disable of an identity, `{requested_at, effective_at}` while its status
-- is `disabling`, NULL otherwise. Applied into a fresh build schema with search_path set to it,
-- so names are unqualified. Append-only once released (HASHES).
ALTER TABLE identities ADD COLUMN pending_disable jsonb NULL;
