-- FTR-010: passkeys (WebAuthn credentials). Private store only; nothing goes to git.
-- The public key is stored only sealed (purpose PasskeyKey, context user_id 0x00 credential_id), so a
-- database writer without the KMS cannot plant a key. No attestation, AAGUID, transports, label or
-- device data is kept. Every table has a user_id column, so delete_user removes all of it at disable.
-- A passkey exists only beside a live TOTP factor: both tables reference second_factor ON DELETE
-- RESTRICT, so the TOTP row cannot be deleted while passkeys exist (renewal UPDATEs it in place).
CREATE TABLE IF NOT EXISTS passkey_user_handles (       -- one random WebAuthn user handle per identity
  user_id    text PRIMARY KEY REFERENCES second_factor (user_id) ON DELETE RESTRICT,
  handle     bytea NOT NULL UNIQUE,                     -- 32 random bytes, not derived from anything
  created_at timestamptz NOT NULL );
CREATE TABLE IF NOT EXISTS passkeys (
  id             uuid PRIMARY KEY,                      -- the row id used in URLs, never the credential id
  user_id        text NOT NULL REFERENCES second_factor (user_id) ON DELETE RESTRICT,
  credential_id  bytea NOT NULL UNIQUE,                 -- <= 1023 bytes (§7.1 step 25), unique across users (step 26)
  public_key_ct  bytea NOT NULL,                        -- sealed: alg (i16 BE) || key (65-byte SEC1 point or 32-byte Ed25519)
  public_key_scheme text NOT NULL,                      -- sealer scheme and key reference, as second_factor.totp_key_id
  sign_count     bigint NOT NULL,                       -- last accepted signature counter (u32)
  created_at     timestamptz NOT NULL );
CREATE INDEX IF NOT EXISTS passkeys_by_user ON passkeys (user_id);
CREATE TABLE IF NOT EXISTS passkey_challenges (         -- single-use ceremony challenges
  challenge_sha256 bytea PRIMARY KEY,
  purpose    text NOT NULL CHECK (purpose IN ('register','recover')),
  session    text NOT NULL,                             -- the CertSession fingerprint the page was served to
  user_id    text NULL,                                 -- set for 'register'; NULL for 'recover' (not yet known)
  expires_at timestamptz NOT NULL );
CREATE INDEX IF NOT EXISTS passkey_challenges_expiry ON passkey_challenges (expires_at);
