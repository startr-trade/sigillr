//! FEAT-047: the generated icon of an identity (R-3).
//!
//! The icon is computed from the user_id alone: a SHA-256 digest gives a mirrored 5x5 grid and
//! a hue. No randomness, no image input, no upload. If the algorithm ever changes, it gets a
//! new version and a new route (`/icons/v2/`), and v1 stays served.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// The version of the algorithm, part of the icon route and of its `ETag`.
pub const ICON_VERSION: &str = "v1";

/// The domain-separation prefix hashed before the user_id.
const DOMAIN: &[u8] = b"sigillr-identicon-v2\0";

/// `SHA-256(b"sigillr-identicon-v1\0" || user_id)`.
pub(crate) fn digest(user_id: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(user_id.as_bytes());
    h.finalize().into()
}

/// The 15 grid bits of a digest; an all-zero value turns the whole centre column on.
fn grid_bits(d: &[u8; 32]) -> u16 {
    let bits = u16::from_le_bytes([d[0], d[1]]) & 0x7fff;
    if bits == 0 {
        (0..5).map(|r| 1u16 << (r * 3 + 2)).sum()
    } else {
        bits
    }
}

/// The SVG icon of `user_id`, byte for byte as the Design gives it.
pub fn identicon_svg(user_id: &str) -> String {
    let d = digest(user_id);
    let bits = grid_bits(&d);
    let hue = u16::from_be_bytes([d[2], d[3]]) % 360;
    let mut out = String::with_capacity(1200);
    out.push_str(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 7 7" role="img" aria-label="Icon for "#,
    );
    escape_into(&mut out, user_id);
    let _ = write!(
        out,
        r#""><rect width="7" height="7" fill="hsl({hue},25%,94%)"/><g fill="hsl({hue},60%,28%)">"#
    );
    for r in 0..5u16 {
        for c in 0..5u16 {
            let col = if c < 3 { c } else { 4 - c };
            if bits >> (r * 3 + col) & 1 == 1 {
                let _ = write!(
                    out,
                    r#"<rect x="{}" y="{}" width="1" height="1"/>"#,
                    c + 1,
                    r + 1
                );
            }
        }
    }
    out.push_str("</g></svg>");
    out
}

/// The icon's entity tag: `"v1-<first 8 hex of the digest>"` (quotes included).
pub(crate) fn etag(user_id: &str) -> String {
    let d = digest(user_id);
    format!(
        "\"{ICON_VERSION}-{:02x}{:02x}{:02x}{:02x}\"",
        d[0], d[1], d[2], d[3]
    )
}

fn escape_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}
