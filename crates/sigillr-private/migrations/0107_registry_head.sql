-- DEF-008: the last verified registry head, kept off the registry volume, and every deliberate
-- restore. Additive and safe to run twice (B-066, B-074); an older binary ignores both tables.
-- No user_id column: delete_user leaves them alone. Runs in schema sigillr_private.
CREATE TABLE IF NOT EXISTS registry_head (
  singleton     boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
  origin        text        NOT NULL,
  head          text        NOT NULL CHECK (head ~ '^[0-9a-f]{40}$'),
  advanced_at   timestamptz NOT NULL,
  pending       text        NULL CHECK (pending IN ('initialised', 'adopted', 'restored')),
  restored_from text        NULL CHECK (restored_from ~ '^[0-9a-f]{40}$'),
  restored_to   text        NULL CHECK (restored_to ~ '^[0-9a-f]{40}$')
);
CREATE TABLE IF NOT EXISTS registry_restores (
  id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  from_head   text        NOT NULL CHECK (from_head ~ '^[0-9a-f]{40}$'),
  to_head     text        NOT NULL CHECK (to_head ~ '^[0-9a-f]{40}$'),
  notice      text        NOT NULL CHECK (notice ~ '^[0-9a-f]{40}$'),
  restored_at timestamptz NOT NULL
);
