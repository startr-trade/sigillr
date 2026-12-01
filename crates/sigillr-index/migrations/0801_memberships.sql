-- FEAT-046: organisation memberships, rebuilt from `members` and `admins` of organisation
-- identities. Applied into a fresh build schema with search_path set to it. Append-only once
-- released (HASHES).
ALTER TABLE identities ADD COLUMN admins text[] NOT NULL DEFAULT '{}';
CREATE TABLE memberships (
  org_user_id    text NOT NULL REFERENCES identities (user_id) ON DELETE CASCADE,
  member_user_id text NOT NULL,
  since_op       integer NOT NULL,      -- seq of the latest member-add op naming this member
  since          timestamptz NOT NULL,  -- that op's `at`
  PRIMARY KEY (org_user_id, member_user_id)
);
CREATE INDEX memberships_by_member ON memberships (member_user_id);
