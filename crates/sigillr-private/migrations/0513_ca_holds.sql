-- FTR-013: a CA's hold on a bound key, private state only, never in the registry. One row per
-- key whose recorded certificate (the revocation_inputs serial) is on hold. The row is sticky:
-- an unknown answer leaves it; only a fresh good for the recorded serial (the hold lifted) or a
-- final revocation (published, then the row deleted) removes it. Additive and safe to run twice
-- (B-066); the previous release never reads the table (B-074). It carries user_id, so
-- delete_user removes its rows with the identity's other private data (FEAT-036).
CREATE TABLE IF NOT EXISTS ca_holds (
  fingerprint  text        PRIMARY KEY,
  user_id      text        NOT NULL,              -- for delete_user
  serial       bytea       NOT NULL,              -- the held certificate (the recorded one)
  hold_reason  text        NOT NULL CHECK (hold_reason IN ('certificateHold', 'superseded')),
  source       text        NOT NULL CHECK (source IN ('ocsp', 'crl', 'staple')),
  held_since   timestamptz NOT NULL,              -- first seen held; kept while the hold lasts
  last_seen_at timestamptz NOT NULL               -- last answer that said held
);
CREATE INDEX IF NOT EXISTS ca_holds_by_user ON ca_holds (user_id);
