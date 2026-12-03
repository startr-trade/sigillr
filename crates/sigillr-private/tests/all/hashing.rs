//! R-2: only hashes of refresh tokens are kept, never the tokens (no database needed).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sigillr_private::{GrantId, NewTokenRow, RefreshToken, TOKEN_PREFIX, TokenHash};
use time::OffsetDateTime;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn refresh_tokens_stored_hashed() {
    for _ in 0..16 {
        let t = RefreshToken::generate();
        let plain = t.expose().to_owned();
        let secret = plain.strip_prefix(TOKEN_PREFIX).expect("srt_ prefix");
        assert_eq!(secret.len(), 43, "43 base64url characters: {plain:?}");
        assert_eq!(URL_SAFE_NO_PAD.decode(secret).expect("base64url").len(), 32);

        // TokenHash::of(t) is SHA-256(t) ...
        let h = TokenHash::of(&plain);
        let want: [u8; 32] = Sha256::digest(plain.as_bytes()).into();
        assert_eq!(h.as_bytes(), &want);
        assert_eq!(t.hash(), h);
        // ... and not a prefix or encoding of t.
        let raw = URL_SAFE_NO_PAD.decode(secret).expect("base64url");
        assert_ne!(&h.as_bytes()[..], &raw[..]);
        for enc in [
            hex(h.as_bytes()),
            STANDARD.encode(h.as_bytes()),
            URL_SAFE_NO_PAD.encode(h.as_bytes()),
        ] {
            assert!(!plain.contains(&enc) && !enc.contains(secret));
            assert!(!enc.starts_with(&secret[..8]));
        }
        assert!(!plain.as_bytes().starts_with(&h.as_bytes()[..8]));

        // The insert row carries the hash only.
        let row = NewTokenRow::new(
            &t,
            GrantId::from(uuid::Uuid::new_v4()),
            OffsetDateTime::now_utc(),
        );
        assert_eq!(row.hash, h);
        let dbg = format!("{row:?}");
        assert!(
            !dbg.contains(&plain) && !dbg.contains(secret),
            "row Debug leaks: {dbg}"
        );

        // The token's own Debug and Display are redacted.
        for shown in [format!("{t:?}"), format!("{t}"), format!("{h:?}")] {
            assert!(!shown.contains(secret), "leaks the secret: {shown}");
        }
        assert_eq!(format!("{t}"), "srt_…redacted");
    }
    // A known vector: SHA-256("abc").
    assert_eq!(
        hex(TokenHash::of("abc").as_bytes()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
