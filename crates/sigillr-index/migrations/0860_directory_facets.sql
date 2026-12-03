-- FTR-035: the directory's combined tags read the other tags of an identity, and the
-- projection's delete by user_id would otherwise scan identity_tags. Additive, safe to rerun.
CREATE INDEX IF NOT EXISTS identity_tags_by_user ON identity_tags (user_id, tag);
