-- FEAT-041: subkey aliases. Each subkey fingerprint a key record lists (KeyRecord::subkeys)
-- names its primary key, so a lookup by the subkey finds the key. Applied into a fresh build
-- schema with search_path set to it, so names are unqualified. Append-only once released (HASHES).
CREATE TABLE key_alias (
  fingerprint          text PRIMARY KEY,
  primary_fingerprint  text NOT NULL
);
