//! Which key fingerprints a lookup text can name.

use std::fmt;

use sigillr_model::Fingerprint;

/// Why a key query was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyQueryError {
    /// An 8- or 16-hex key id: too short to name one key.
    Ambiguous,
    /// Not a fingerprint in any accepted form (including `MD5:`).
    Malformed,
}

impl fmt::Display for KeyQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyQueryError::Ambiguous => "key id is ambiguous; give the full fingerprint",
            KeyQueryError::Malformed => "not a key fingerprint",
        })
    }
}

impl std::error::Error for KeyQueryError {}

/// Accepts a Fingerprint's own forms (`<alg>:<hex>`, `<alg>-<hex>`, bare 64 hex), `SHA256:<base64>`
/// (OpenSSH, with or without padding), and 40 or 64 hex with optional `0x`, spaces and colons (GPG),
/// any case. Refuses `MD5:`, 8- and 16-hex key ids (ambiguous), and anything else. Returns every
/// Fingerprint the text could name: a bare 64-hex value is `[sha256, ssh, gpg v6]`;
/// `SHA256:<base64>` is `[ssh]`; 40 hex is `[gpg]`.
pub fn parse_key_query(s: &str) -> Result<Vec<Fingerprint>, KeyQueryError> {
    let s = s.trim();
    if let Some((alg, rest)) = split_prefix(s) {
        if alg == "sha256" && !is_hex_text(rest) {
            // OpenSSH's `SHA256:<base64>`.
            let bytes = base64_decode(rest).ok_or(KeyQueryError::Malformed)?;
            if bytes.len() != 32 {
                return Err(KeyQueryError::Malformed);
            }
            return Ok(vec![one("ssh", &hex(&bytes))?]);
        }
        let digest = clean_hex(rest).ok_or(KeyQueryError::Malformed)?;
        return Ok(vec![one(alg, &digest)?]);
    }
    let digest = clean_hex(s).ok_or(KeyQueryError::Malformed)?;
    match digest.len() {
        64 => Ok(vec![
            one("sha256", &digest)?,
            one("ssh", &digest)?,
            one("gpg", &digest)?,
        ]),
        40 => Ok(vec![one("gpg", &digest)?]),
        8 | 16 => Err(KeyQueryError::Ambiguous),
        _ => Err(KeyQueryError::Malformed),
    }
}

fn one(alg: &str, hex: &str) -> Result<Fingerprint, KeyQueryError> {
    format!("{alg}:{hex}")
        .parse()
        .map_err(|_| KeyQueryError::Malformed)
}

/// A known `<alg>:` or `<alg>-` prefix, lower-cased, and the rest.
fn split_prefix(s: &str) -> Option<(&'static str, &str)> {
    for alg in ["sha256", "ssh", "gpg"] {
        if s.len() > alg.len()
            && s.is_char_boundary(alg.len())
            && s[..alg.len()].eq_ignore_ascii_case(alg)
            && matches!(s.as_bytes()[alg.len()], b':' | b'-')
        {
            return Some((alg, &s[alg.len() + 1..]));
        }
    }
    None
}

fn is_hex_text(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Lower-case hex with an optional `0x` and any spaces and colons removed.
fn clean_hex(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let out: String = s
        .chars()
        .filter(|c| !matches!(c, ' ' | ':'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    is_hex_text(&out).then_some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Standard-alphabet base64, padding optional.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_model::FpAlg;

    const H64: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const H40: &str = "00112233445566778899aabbccddeeff00112233";

    fn algs(v: &[Fingerprint]) -> Vec<FpAlg> {
        v.iter().map(|f| f.alg()).collect()
    }

    #[test]
    fn fingerprint_forms_normalise() {
        let ssh: Fingerprint = format!("ssh:{H64}").parse().unwrap();
        // Own forms, either separator, any case.
        for s in [
            format!("ssh:{H64}"),
            format!("ssh-{H64}"),
            format!("SSH:{}", H64.to_uppercase()),
            format!("  ssh:{H64} "),
        ] {
            assert_eq!(parse_key_query(&s).unwrap(), vec![ssh], "{s}");
        }
        let sha: Fingerprint = format!("sha256:{H64}").parse().unwrap();
        assert_eq!(
            parse_key_query(&format!("sha256-{H64}")).unwrap(),
            vec![sha]
        );
        assert_eq!(
            parse_key_query(&format!("SHA256:{}", H64.to_uppercase())).unwrap(),
            vec![sha]
        );
        // Bare 64 hex is every 32-byte kind.
        let v = parse_key_query(H64).unwrap();
        assert_eq!(algs(&v), vec![FpAlg::Sha256, FpAlg::Ssh, FpAlg::Gpg]);
        // OpenSSH SHA256:<base64>, with and without padding: 32 bytes 00..1f.
        let raw: Vec<u8> = (0u8..32).collect();
        let b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let want: Fingerprint = format!("ssh:{}", hex(&raw)).parse().unwrap();
        assert_eq!(
            parse_key_query(&format!("SHA256:{b64}")).unwrap(),
            vec![want]
        );
        assert_eq!(
            parse_key_query(&format!("SHA256:{b64}=")).unwrap(),
            vec![want]
        );
        // GPG: 40 hex with 0x, spaces, colons, case.
        let gpg: Fingerprint = format!("gpg:{H40}").parse().unwrap();
        assert_eq!(parse_key_query(H40).unwrap(), vec![gpg]);
        assert_eq!(
            parse_key_query(&format!("0x{}", H40.to_uppercase())).unwrap(),
            vec![gpg]
        );
        let spaced: Vec<String> = H40
            .as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into())
            .collect();
        assert_eq!(parse_key_query(&spaced.join(" ")).unwrap(), vec![gpg]);
        let colons: Vec<String> = H40
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).into())
            .collect();
        assert_eq!(parse_key_query(&colons.join(":")).unwrap(), vec![gpg]);
        assert_eq!(parse_key_query(&format!("gpg:{H40}")).unwrap(), vec![gpg]);
        // Refused.
        assert_eq!(parse_key_query("00112233"), Err(KeyQueryError::Ambiguous));
        assert_eq!(
            parse_key_query("0x00112233445566aa"),
            Err(KeyQueryError::Ambiguous)
        );
        for bad in [
            "",
            "MD5:00:11:22",
            "SHA256:not base64!",
            "SHA256:AAEC",
            "ssh:zz",
            "gpg:abcd",
            "hello",
        ] {
            assert_eq!(parse_key_query(bad), Err(KeyQueryError::Malformed), "{bad}");
        }
    }
}
