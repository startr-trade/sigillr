-- FEAT-047: the directory (browse by tag, search by pseudonym). Rows only for active
-- identities; folded with sigillr_index::directory::fold. Append-only once released (HASHES).
CREATE TABLE identity_tags (
  tag     text NOT NULL,          -- folded
  user_id text NOT NULL,
  PRIMARY KEY (tag, user_id)
);
CREATE TABLE tag_counts (tag text PRIMARY KEY, n integer NOT NULL);
CREATE TABLE search_terms (
  term    text NOT NULL,          -- folded word of the pseudonym
  user_id text NOT NULL,
  PRIMARY KEY (term, user_id)
);
CREATE INDEX search_terms_prefix ON search_terms (term text_pattern_ops, user_id);
