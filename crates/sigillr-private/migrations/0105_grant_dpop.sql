-- FEAT-020: a public client's DPoP key thumbprint (RFC 9449 §5) on its grant, so a refresh is
-- accepted only with a proof from the key the grant was made with. A confidential client has
-- none: its refresh is bound by client authentication. Additive and safe to run twice (B-066,
-- B-074); an older binary ignores the column. Runs in schema sigillr_private (search_path).
ALTER TABLE grants ADD COLUMN IF NOT EXISTS dpop_jkt text NULL;
