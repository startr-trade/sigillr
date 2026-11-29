//! The short display form of a fingerprint, for pages. The full form is
//! [`Fingerprint`]'s `Display` (FEAT-011).

use sigillr_model::Fingerprint;
use sigillr_model::id::to_hex;

/// `"sha256:3b0c9a1f…e1d2"`: the algorithm prefix, the first 4 and the last 2 bytes in hex.
pub fn short(fp: &Fingerprint) -> String {
    let b = fp.as_bytes();
    let head = &b[..4.min(b.len())];
    let tail = &b[b.len().saturating_sub(2)..];
    format!("{}:{}…{}", fp.alg().prefix(), to_hex(head), to_hex(tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_keeps_prefix_head_and_tail() {
        let fp = Fingerprint::of_spki(b"spki");
        let full = fp.hex();
        assert_eq!(
            short(&fp),
            format!("sha256:{}…{}", &full[..8], &full[full.len() - 4..])
        );
    }
}
