-- FEAT-027: an access token's own revocation mark. end_grants sets it on every access token of the
-- grants it ends; FEAT-029 sets it for one token. NULL, as every existing row has, means not
-- revoked. Additive, nullable and safe to run twice (B-066, B-074); an older binary ignores the
-- column. The index on grant_id already exists (0104). Runs in schema sigillr_private (search_path).
ALTER TABLE access_tokens ADD COLUMN IF NOT EXISTS revoked_at timestamptz NULL;
