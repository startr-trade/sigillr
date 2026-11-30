-- FEAT-048: impersonation reports, name-refusal appeals and the allowances an upheld appeal
-- grants. Private data only, never in git. No column holds an address, a time of day, a
-- certificate or anything about the reporter or appellant, and no table has a user_id column, so
-- delete_user does not touch them. Additive and safe to run twice (ADR-0030). Runs in schema
-- sigillr_private (search_path).
CREATE TABLE IF NOT EXISTS abuse_reports (
  report_id     uuid PRIMARY KEY,
  target        text NOT NULL,                 -- the reported user_id
  reason        text NOT NULL,                 -- 'impersonation'
  note          text,                          -- at most 500 chars, screened
  created_day   date NOT NULL,                 -- the day only, never a time
  status        text NOT NULL DEFAULT 'open',  -- open | dismissed | upheld
  decided_day   date,
  decision_note text,
  audited       boolean NOT NULL DEFAULT false -- the decision's audit event was emitted
);
CREATE INDEX IF NOT EXISTS abuse_reports_open ON abuse_reports (status, created_day);
CREATE TABLE IF NOT EXISTS appeals (
  appeal_id     uuid PRIMARY KEY,
  token_hash    bytea NOT NULL,                -- SHA-256 of the secret shown once
  kind          text NOT NULL,                 -- 'user_id' | 'pseudonym'
  value         text NOT NULL,                 -- the refused string, as typed
  refusal_code  text NOT NULL,                 -- Reason::code() of the rule that refuses it now
  note          text,
  created_day   date NOT NULL,
  status        text NOT NULL DEFAULT 'open',  -- open | upheld | rejected
  decided_day   date,
  decision_note text,
  audited       boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS name_allowances (
  kind text NOT NULL, value_fold text NOT NULL, refusal_code text NOT NULL, granted_day date NOT NULL,
  PRIMARY KEY (kind, value_fold)
);
