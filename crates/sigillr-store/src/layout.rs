//! The repository layout: the only place registry paths are built.
//!
//! This is scheme C of FEAT-010, chosen by FTR-015: two levels of hash buckets (65 536 in all),
//! so every tree stays small as the registry grows. The layout is permanent from the first
//! registration. Every path is ASCII, lower-case, `/`-separated and free of `:`, built only from
//! validated [`UserId`] and [`Fingerprint`] values, never from request strings.
//!
//! ```text
//! README.md
//! .sigillr/format
//! .sigillr/allowed_signers
//! identities/<h0h1>/<h2h3>/<user_id>/identity.yaml       h = hex SHA-256(user_id)
//! identities/<h0h1>/<h2h3>/<user_id>/keys/<alg>-<hex>.yaml
//! identities/<h0h1>/<h2h3>/<user_id>/ops/<seq:06>.yaml
//! identities/<h0h1>/<h2h3>/<user_id>/ops/<seq:06>.yaml.sig
//! fingerprints/<x0x1>/<x2x3>/<alg>-<hex>                 x = the fingerprint hex
//! ```

use sigillr_model::id::{sha256, to_hex};
use sigillr_model::{Fingerprint, OpSeq, UserId};

/// The registry format version this crate reads and writes.
pub const FORMAT_VERSION: &str = "sigillr.registry/v1";
/// The layout scheme name recorded in `.sigillr/format`.
pub const LAYOUT_SCHEME: &str = "C";

/// The root README.
pub const README: &str = "README.md";
/// The format marker.
pub const FORMAT: &str = ".sigillr/format";
/// The allowed-signers file of the service key.
pub const ALLOWED_SIGNERS: &str = ".sigillr/allowed_signers";
/// The directory of the restore notices (DEF-008).
pub const RESTORES: &str = ".sigillr/restores";
/// The directory of every identity.
pub const IDENTITIES: &str = "identities";
/// The directory of every fingerprint file.
pub const FINGERPRINTS: &str = "fingerprints";

/// The two bucket names of a user_id: the first and second bytes of SHA-256 over its bytes, as hex.
pub fn identity_buckets(id: &UserId) -> (String, String) {
    let h = sha256(id.as_str().as_bytes());
    (to_hex(&h[..1]), to_hex(&h[1..2]))
}

/// `identities/<h0h1>/<h2h3>/<user_id>`
pub fn identity_dir(id: &UserId) -> String {
    let (b0, b1) = identity_buckets(id);
    format!("{IDENTITIES}/{b0}/{b1}/{}", id.as_str())
}

/// `identities/<h0h1>/<h2h3>/<user_id>/identity.yaml`
pub fn identity_file(id: &UserId) -> String {
    format!("{}/identity.yaml", identity_dir(id))
}

/// `identities/<h0h1>/<h2h3>/<user_id>/keys`
pub fn keys_dir(id: &UserId) -> String {
    format!("{}/keys", identity_dir(id))
}

/// `identities/<h0h1>/<h2h3>/<user_id>/keys/<alg>-<hex>.yaml`
pub fn key_file(id: &UserId, fp: &Fingerprint) -> String {
    format!("{}/{}.yaml", keys_dir(id), fp.file_name())
}

/// `identities/<h0h1>/<h2h3>/<user_id>/ops`
pub fn ops_dir(id: &UserId) -> String {
    format!("{}/ops", identity_dir(id))
}

/// The file name of op `seq`: `<seq:06>.yaml`.
pub fn op_file_name(seq: OpSeq) -> String {
    format!("{:06}.yaml", seq.get())
}

/// `identities/<h0h1>/<h2h3>/<user_id>/ops/<seq:06>.yaml`
pub fn op_file(id: &UserId, seq: OpSeq) -> String {
    format!("{}/{}", ops_dir(id), op_file_name(seq))
}

/// `identities/<h0h1>/<h2h3>/<user_id>/ops/<seq:06>.yaml.sig`
pub fn op_sig_file(id: &UserId, seq: OpSeq) -> String {
    format!("{}.sig", op_file(id, seq))
}

/// `.sigillr/restores/<seq:06>.yaml`: restore notice `seq` (DEF-008).
pub fn restore_file(seq: u32) -> String {
    format!("{RESTORES}/{seq:06}.yaml")
}

/// `.sigillr/restores/<seq:06>.yaml.sig`
pub fn restore_sig_file(seq: u32) -> String {
    format!("{}.sig", restore_file(seq))
}

/// The two bucket names of a fingerprint: its first and second bytes, as hex.
pub fn fingerprint_buckets(fp: &Fingerprint) -> (String, String) {
    let hex = fp.hex();
    (hex[..2].to_owned(), hex[2..4].to_owned())
}

/// `fingerprints/<x0x1>/<x2x3>/<alg>-<hex>`
pub fn fingerprint_file(fp: &Fingerprint) -> String {
    let (b0, b1) = fingerprint_buckets(fp);
    format!("{FINGERPRINTS}/{b0}/{b1}/{}", fp.file_name())
}

/// Whether `name` is a bucket name: two lower-case hex characters.
pub fn is_bucket_name(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The contents of `.sigillr/format`, written once by `init`.
pub fn format_file(origin: &str) -> String {
    format!("{FORMAT_VERSION}\nlayout: {LAYOUT_SCHEME}\norigin: {origin}\n")
}

/// What `.sigillr/format` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatInfo {
    /// The format version line, e.g. `sigillr.registry/v1`.
    pub version: String,
    /// The layout scheme.
    pub layout: String,
    /// The instance this registry belongs to (its `SIGILLR_PUBLIC_ORIGIN`).
    pub origin: String,
}

/// Parses `.sigillr/format`. `None` when it is not the shape [`format_file`] writes.
pub fn parse_format_file(text: &str) -> Option<FormatInfo> {
    let mut lines = text.lines();
    let version = lines.next()?.trim().to_owned();
    let mut layout = None;
    let mut origin = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("layout:") {
            layout = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("origin:") {
            origin = Some(v.trim().to_owned());
        }
    }
    Some(FormatInfo {
        version,
        layout: layout?,
        origin: origin?,
    })
}

/// The root README, committed by `init`.
pub fn readme(origin: &str) -> String {
    format!(
        "# sigillr registry\n\n\
         This repository is the public identity registry of the sigillr instance at {origin}.\n\
         Only that service writes to it, and every commit is signed with its key.\n\n\
         Verify a clone with `git verify-commit`, using `.sigillr/allowed_signers` as\n\
         `gpg.ssh.allowedSignersFile`, or with `sigillr registry verify`.\n\
         Identities live under `identities/<h0h1>/<h2h3>/<user_id>/` and fingerprint files under\n\
         `fingerprints/<x0x1>/<x2x3>/`: two levels of buckets named by the first two bytes of\n\
         the hash (SHA-256 of the user_id, or the fingerprint itself), in hex.\n\
         Each op under `identities/*/*/*/ops/` is signed on its own (namespace `sigillr-op`).\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_paths_use_two_bucket_levels() {
        let id = UserId::from_registry("alice").unwrap();
        // SHA-256("alice") = 2bd806c9...
        assert_eq!(identity_buckets(&id), ("2b".to_owned(), "d8".to_owned()));
        assert_eq!(identity_dir(&id), "identities/2b/d8/alice");
        assert_eq!(identity_file(&id), "identities/2b/d8/alice/identity.yaml");
        assert_eq!(
            op_file(&id, OpSeq::new(2)),
            "identities/2b/d8/alice/ops/000002.yaml"
        );
        assert_eq!(
            op_sig_file(&id, OpSeq::new(2)),
            "identities/2b/d8/alice/ops/000002.yaml.sig"
        );
        // SHA-256("k") = 8254c329...
        let fp = Fingerprint::of_spki(b"k");
        let name = "sha256-8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a";
        assert_eq!(fingerprint_buckets(&fp), ("82".to_owned(), "54".to_owned()));
        assert_eq!(
            key_file(&id, &fp),
            format!("identities/2b/d8/alice/keys/{name}.yaml")
        );
        assert_eq!(fingerprint_file(&fp), format!("fingerprints/82/54/{name}"));
        assert!(format_file("https://x.test").contains("\nlayout: C\n"));
        let f = parse_format_file(&format_file("https://x.test")).unwrap();
        assert_eq!(f.version, FORMAT_VERSION);
        assert_eq!(f.layout, "C");
        assert_eq!(f.origin, "https://x.test");
        assert!(is_bucket_name("0f") && !is_bucket_name("0F") && !is_bucket_name("0"));
    }
}
