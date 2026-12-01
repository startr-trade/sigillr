-- FEAT-036: the intent row of a disable's completion. Written before the registry commit that
-- makes the disable effective and deleted with the rest of the person's private data by
-- delete_user (it has a user_id column), so a crash between the steps resumes from here.
-- Additive and safe to run twice (ADR-0030). Runs in schema sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS disable_completion (
  user_id text PRIMARY KEY, started_at timestamptz NOT NULL,
  public_done boolean NOT NULL DEFAULT false, logout_enqueued_at timestamptz NULL);
