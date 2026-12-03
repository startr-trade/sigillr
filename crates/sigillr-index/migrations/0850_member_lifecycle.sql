-- FTR-034: membership lifecycle. When an identity ended (disabled or retired), one span per
-- membership that ended by leaving or removal (with whether the member was an admin), and the
-- member names of parked organisations. Additive, safe to run twice, destroys nothing; every
-- row is rebuilt from the registry. Append-only once released (HASHES).
ALTER TABLE identities ADD COLUMN IF NOT EXISTS ended_at timestamptz NULL;
CREATE TABLE IF NOT EXISTS membership_history (
  org_user_id    text NOT NULL REFERENCES identities (user_id) ON DELETE CASCADE,
  member_user_id text NOT NULL,
  from_op        integer NOT NULL,
  from_at        timestamptz NOT NULL,
  to_op          integer NOT NULL,
  to_at          timestamptz NOT NULL,
  how            text NOT NULL CHECK (how IN ('left', 'removed')),
  was_admin      boolean NOT NULL DEFAULT false,
  PRIMARY KEY (org_user_id, member_user_id, from_op)
);
CREATE INDEX IF NOT EXISTS membership_history_page
  ON membership_history (org_user_id, to_at DESC, member_user_id, from_op);
CREATE INDEX IF NOT EXISTS membership_history_by_prefix
  ON membership_history (org_user_id, member_user_id text_pattern_ops);
CREATE INDEX IF NOT EXISTS membership_history_by_member
  ON membership_history (member_user_id, from_at DESC);
CREATE INDEX IF NOT EXISTS memberships_by_prefix
  ON memberships (org_user_id, member_user_id text_pattern_ops);
-- memberships_by_role is not created: the primary key (org_user_id, member_user_id) serves it.
CREATE TABLE IF NOT EXISTS parked_memberships (
  org_user_id    text NOT NULL REFERENCES parked (user_id) ON DELETE CASCADE,
  member_user_id text NOT NULL,
  PRIMARY KEY (org_user_id, member_user_id)
);
CREATE INDEX IF NOT EXISTS parked_memberships_by_member ON parked_memberships (member_user_id);
