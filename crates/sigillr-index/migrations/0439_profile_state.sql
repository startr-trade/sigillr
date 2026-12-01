-- FEAT-039: when the identity's profile was retired, the `at` of its first `retire` op; NULL
-- while the profile is active. The profile projection fills it. Applied into a fresh build
-- schema with search_path set to it, so names are unqualified. Append-only once released (HASHES).
ALTER TABLE identities ADD COLUMN profile_retired_at timestamptz NULL;
