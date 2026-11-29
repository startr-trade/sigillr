//! The repository layout: the only place registry paths are built.
//!
//! This is scheme B of FEAT-010, a placeholder until that spike's finding confirms or replaces
//! it. Every path is ASCII, lower-case, `/`-separated and free of `:`, built only from validated
//! [`UserId`] and [`Fingerprint`] values, never from request strings.
//!
//! ```text
//! README.md
//! .sigillr/format
//! .sigillr/allowed_signers
//! identities/<h0h1>/<user_id>/identity.yaml       h = hex SHA-256(user_id)
//! identities/<h0h1>/<user_id>/keys/<alg>-<hex>.yaml
//! identities/<h0h1>/<user_id>/ops/<seq:06>.yaml
//! identities/<h0h1>/<user_id>/ops/<seq:06>.yaml.sig
//! fingerprints/<x0x1>/<alg>-<hex>                 x = the fingerprint hex
//! ```

use sigillr_model::id::{sha256, to_hex};
use sigillr_model::{Fingerprint, OpSeq, UserId};

/// The registry format version this crate reads and writes.
pub const FORMAT_VERSION: &str = "sigillr.registry/v1";
/// The layout scheme name recorded in `.sigillr/format`.
pub const LAYOUT_SCHEME: &str = "B";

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

/// The two-hex bucket of a user_id: the first byte of SHA-256 over its bytes.
pub fn identity_bucket(id: &UserId) -> String {
    to_hex(&sha256(id.as_str().as_bytes())[..1])
}

/// `identities/<h0h1>/<user_id>`
pub fn identity_dir(id: &UserId) -> String {
    format!("{IDENTITIES}/{}/{}", identity_bucket(id), id.as_str())
}

/// `identities/<h0h1>/<user_id>/identity.yaml`
pub fn identity_file(id: &UserId) -> String {
    format!("{}/identity.yaml", identity_dir(id))
}

/// `identities/<h0h1>/<user_id>/keys`
pub fn keys_dir(id: &UserId) -> String {
    format!("{}/keys", identity_dir(id))
}

/// `identities/<h0h1>/<user_id>/keys/<alg>-<hex>.yaml`
pub fn key_file(id: &UserId, fp: &Fingerprint) -> String {
    format!("{}/{}.yaml", keys_dir(id), fp.file_name())
}

/// `identities/<h0h1>/<user_id>/ops`
pub fn ops_dir(id: &UserId) -> String {
    format!("{}/ops", identity_dir(id))
}

/// The file name of op `seq`: `<seq:06>.yaml`.
pub fn op_file_name(seq: OpSeq) -> String {
    format!("{:06}.yaml", seq.get())
}

/// `identities/<h0h1>/<user_id>/ops/<seq:06>.yaml`
pub fn op_file(id: &UserId, seq: OpSeq) -> String {
    format!("{}/{}", ops_dir(id), op_file_name(seq))
}

/// `identities/<h0h1>/<user_id>/ops/<seq:06>.yaml.sig`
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

/// The two-hex bucket of a fingerprint: its first byte.
pub fn fingerprint_bucket(fp: &Fingerprint) -> String {
    fp.hex()[..2].to_owned()
}

/// `fingerprints/<x0x1>/<alg>-<hex>`
pub fn fingerprint_file(fp: &Fingerprint) -> String {
    format!(
        "{FINGERPRINTS}/{}/{}",
        fingerprint_bucket(fp),
        fp.file_name()
    )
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
         Each op under `identities/*/*/ops/` is signed on its own (namespace `sigillr-op`).\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_scheme_b() {
        let id = UserId::from_registry("alice").unwrap();
        let fp = Fingerprint::of_spki(b"k");
        let b = identity_bucket(&id);
        assert_eq!(b.len(), 2);
        assert_eq!(
            identity_file(&id),
            format!("identities/{b}/alice/identity.yaml")
        );
        assert_eq!(
            op_sig_file(&id, OpSeq::new(2)),
            format!("identities/{b}/alice/ops/000002.yaml.sig")
        );
        assert_eq!(
            key_file(&id, &fp),
            format!("identities/{b}/alice/keys/{}.yaml", fp.file_name())
        );
        assert_eq!(
            fingerprint_file(&fp),
            format!("fingerprints/{}/{}", &fp.hex()[..2], fp.file_name())
        );
        let f = parse_format_file(&format_file("https://x.test")).unwrap();
        assert_eq!(f.version, FORMAT_VERSION);
        assert_eq!(f.layout, "B");
        assert_eq!(f.origin, "https://x.test");
    }
}
