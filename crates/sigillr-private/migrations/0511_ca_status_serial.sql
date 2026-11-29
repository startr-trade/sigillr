-- FTR-011: the shared CA status row names the certificate its answer is about. Several
-- certificates can share a key (a CA renewal keeps the key), and the row is keyed by the key's
-- fingerprint, so an answer is reused only for the same serial. A row written before this
-- column (serial NULL) is never reused, which costs one fetch. Additive and safe to run twice
-- (B-066); the previous release ignores the column and writes NULL, so a rollback is harmless
-- (B-074). Private store only; the serial is never published (Q-4).
ALTER TABLE ca_status ADD COLUMN IF NOT EXISTS serial bytea NULL;
