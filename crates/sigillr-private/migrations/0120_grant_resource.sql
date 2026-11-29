-- MNT-006 (corrects FEAT-020): the resource (RFC 8707) named in the authorisation request, kept
-- on the grant so the code exchange and every refresh give an access token for that audience.
-- NULL, as every existing grant has, means the client's first allowed resource, as before.
-- Additive and safe to run twice (B-066, B-074); an older binary ignores the column. Runs in
-- schema sigillr_private (search_path).
ALTER TABLE grants ADD COLUMN IF NOT EXISTS resource text NULL;
