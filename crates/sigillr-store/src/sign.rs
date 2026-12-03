//! SSHSIG signatures over commits (namespace `git`) and ops (namespace `sigillr-op`), and the
//! allowed-signers file that names the trusted keys.
//!
//! A commit signature is byte-for-byte what `git commit -S` with `gpg.format=ssh` makes: an
//! armored SSHSIG over the commit object without its `gpgsig` header, stored in that header.

use std::fmt;
use std::path::Path;

use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use zeroize::Zeroizing;

/// The namespace of commit signatures (git's).
pub const COMMIT_NAMESPACE: &str = "git";
/// The namespace of op signatures.
pub const OP_NAMESPACE: &str = "sigillr-op";
/// The principal the service key is listed under in `.sigillr/allowed_signers`.
pub const PRINCIPAL: &str = "sigillr";
/// The commit header that carries the signature.
pub const GPGSIG: &str = "gpgsig";

/// Why a key could not be loaded or a signature not made.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The key file could not be read.
    #[error("signing key: {0}")]
    Io(#[from] std::io::Error),
    /// The key file is not an unencrypted OpenSSH Ed25519 key.
    #[error("signing key must be an OpenSSH Ed25519 key")]
    NotEd25519,
    /// Signing or encoding failed.
    #[error("signing failed: {0}")]
    Ssh(String),
}

/// Why a signature does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The signature is not an armored SSHSIG.
    #[error("not an SSH signature")]
    Malformed,
    /// It was made by a key that is not trusted (for this namespace).
    #[error("signed by an untrusted key")]
    Untrusted,
    /// It does not verify over the message.
    #[error("bad signature")]
    Bad,
}

/// The service key: an unencrypted OpenSSH Ed25519 private key, read once and kept in memory.
pub struct Signer {
    key: PrivateKey,
}

const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END: &str = "-----END OPENSSH PRIVATE KEY-----";

/// The key file's armour with its base64 body wrapped at 70 columns, the only width the
/// parser takes. `ssh-keygen` writes 70; OpenTofu's `tls` provider and Go tools write 64.
/// `None` when the file is not an OpenSSH private key armour.
fn rewrap_openssh(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text
        .trim()
        .strip_prefix(OPENSSH_BEGIN)?
        .strip_suffix(OPENSSH_END)?;
    let mut out = Zeroizing::new(String::with_capacity(text.len() + 16));
    out.push_str(OPENSSH_BEGIN);
    let mut col = 70;
    for c in body.chars().filter(|c| !c.is_ascii_whitespace()) {
        if col == 70 {
            out.push('\n');
            col = 0;
        }
        out.push(c);
        col += 1;
    }
    out.push('\n');
    out.push_str(OPENSSH_END);
    out.push('\n');
    Some(out)
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer(<redacted>)")
    }
}

impl Signer {
    /// Reads the key file. Anything but an unencrypted OpenSSH Ed25519 key is refused.
    pub fn load(path: &Path) -> Result<Signer, SignError> {
        let bytes = Zeroizing::new(std::fs::read(path)?);
        let pem = rewrap_openssh(&bytes).ok_or(SignError::NotEd25519)?;
        let key = PrivateKey::from_openssh(pem.as_bytes()).map_err(|_| SignError::NotEd25519)?;
        Signer::from_key(key)
    }

    /// Wraps a key already in memory, with the same check as [`Signer::load`].
    pub fn from_key(key: PrivateKey) -> Result<Signer, SignError> {
        if key.is_encrypted() || key.algorithm() != ssh_key::Algorithm::Ed25519 {
            return Err(SignError::NotEd25519);
        }
        Ok(Signer { key })
    }

    /// The public half.
    pub fn public_key(&self) -> PublicKey {
        self.key.public_key().clone()
    }

    /// An armored SSHSIG over `msg` in `namespace`, hash sha512, LF line endings, ending in LF.
    pub fn sign(&self, namespace: &str, msg: &[u8]) -> Result<String, SignError> {
        let sig = self
            .key
            .sign(namespace, HashAlg::Sha512, msg)
            .map_err(|e| SignError::Ssh(e.to_string()))?;
        let mut pem = sig
            .to_pem(LineEnding::LF)
            .map_err(|e| SignError::Ssh(e.to_string()))?;
        if !pem.ends_with('\n') {
            pem.push('\n');
        }
        Ok(pem)
    }

    /// The `.sig` file of an op: an SSHSIG over the exact op file bytes, namespace `sigillr-op`.
    pub fn op(&self, op_bytes: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(self.sign(OP_NAMESPACE, op_bytes)?.into_bytes())
    }

    /// Signs a commit in place: serialises it without `gpgsig`, signs that in namespace `git`,
    /// and sets the `gpgsig` header. Any `gpgsig` header already present is dropped first.
    pub fn commit(&self, commit: &mut gix::objs::Commit) -> Result<(), SignError> {
        use gix::objs::WriteTo;
        commit.extra_headers.retain(|(k, _)| k != GPGSIG);
        let mut payload = Vec::new();
        commit
            .write_to(&mut payload)
            .map_err(|e| SignError::Ssh(e.to_string()))?;
        let sig = self.sign(COMMIT_NAMESPACE, &payload)?;
        commit
            .extra_headers
            .push((GPGSIG.into(), sig.trim_end_matches('\n').into()));
        Ok(())
    }
}

/// Which configured key a [`PublishedSigner`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerRole {
    /// The service's own signing key.
    Service,
    /// A key of the extra signers file.
    Extra,
}

/// A registry signing key as the instance document publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSigner {
    /// Service key or extra signer.
    pub role: SignerRole,
    /// The OpenSSH public key line, without comment.
    pub key: String,
    /// The OpenSSH `SHA256:` fingerprint.
    pub fingerprint: String,
    /// The line a verifier puts in its `allowed_signers` file, without the trailing newline.
    pub allowed_signers_line: String,
}

impl PublishedSigner {
    fn of(role: SignerRole, entry: AllowedSigner) -> PublishedSigner {
        let mut key = entry.key.clone();
        key.set_comment("");
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let line = AllowedSigners {
            entries: vec![entry],
        }
        .to_file();
        PublishedSigner {
            role,
            key: key.to_openssh().unwrap_or_default().trim_end().to_owned(),
            fingerprint,
            allowed_signers_line: line.trim_end().to_owned(),
        }
    }
}

/// The registry's signing keys as published: the public key of the service key file, then each
/// key of the extra signers file in file order. The private key is read only to derive the
/// public one. Reads no registry.
pub fn published_signers(
    signing_key: &Path,
    extra: Option<&Path>,
) -> Result<Vec<PublishedSigner>, crate::StoreError> {
    let signer = Signer::load(signing_key).map_err(|e| match e {
        SignError::Io(io) => crate::StoreError::Io(io),
        other => crate::StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            other.to_string(),
        )),
    })?;
    let mut out = vec![PublishedSigner::of(
        SignerRole::Service,
        AllowedSigner::service(signer.public_key()),
    )];
    if let Some(path) = extra {
        for entry in AllowedSigners::read(path)?.entries {
            out.push(PublishedSigner::of(SignerRole::Extra, entry));
        }
    }
    Ok(out)
}

/// One trusted key, with the namespaces it may sign in (`None`: any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSigner {
    /// The principals, comma-separated in the file.
    pub principals: Vec<String>,
    /// The `namespaces="…"` option, if given.
    pub namespaces: Option<Vec<String>>,
    /// The public key.
    pub key: PublicKey,
}

impl AllowedSigner {
    /// The service key's entry: `sigillr namespaces="git,sigillr-op" ssh-ed25519 AAAA…`.
    pub fn service(key: PublicKey) -> AllowedSigner {
        AllowedSigner {
            principals: vec![PRINCIPAL.to_owned()],
            namespaces: Some(vec![COMMIT_NAMESPACE.to_owned(), OP_NAMESPACE.to_owned()]),
            key,
        }
    }

    fn allows(&self, namespace: &str) -> bool {
        self.namespaces
            .as_ref()
            .is_none_or(|ns| ns.iter().any(|n| n == namespace))
    }
}

/// The trusted keys: an OpenSSH allowed-signers file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedSigners {
    entries: Vec<AllowedSigner>,
}

/// An allowed-signers line that does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("allowed_signers line {line}: {reason}")]
pub struct SignersParseError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub reason: &'static str,
}

impl AllowedSigners {
    /// No trusted key.
    pub fn new() -> AllowedSigners {
        AllowedSigners::default()
    }

    /// Only the service key.
    pub fn service(key: PublicKey) -> AllowedSigners {
        AllowedSigners {
            entries: vec![AllowedSigner::service(key)],
        }
    }

    /// Adds an entry.
    pub fn push(&mut self, s: AllowedSigner) {
        self.entries.push(s);
    }

    /// Adds every entry of `other`.
    pub fn extend(&mut self, other: AllowedSigners) {
        self.entries.extend(other.entries);
    }

    /// The entries.
    pub fn entries(&self) -> &[AllowedSigner] {
        &self.entries
    }

    /// Parses an allowed-signers file: `principals [options] keytype base64 [comment]` per line;
    /// blank lines and `#` comments are skipped. Only the `namespaces` option is kept.
    pub fn parse(text: &str) -> Result<AllowedSigners, SignersParseError> {
        let mut entries = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |reason| SignersParseError {
                line: i + 1,
                reason,
            };
            let tokens = split_tokens(line);
            let principals = tokens.first().ok_or(err("empty"))?;
            let kpos = tokens
                .iter()
                .position(|t| is_key_type(t))
                .ok_or(err("no key type"))?;
            if kpos == 0 {
                return Err(err("no principals"));
            }
            let blob = tokens.get(kpos + 1).ok_or(err("no key"))?;
            let key = PublicKey::from_openssh(&format!("{} {blob}", tokens[kpos]))
                .map_err(|_| err("bad key"))?;
            let mut namespaces = None;
            for opt in &tokens[1..kpos] {
                for o in split_options(opt) {
                    if let Some(v) = o.strip_prefix("namespaces=") {
                        let v = v.trim_matches('"');
                        namespaces = Some(v.split(',').map(str::to_owned).collect());
                    }
                }
            }
            entries.push(AllowedSigner {
                principals: principals.split(',').map(str::to_owned).collect(),
                namespaces,
                key,
            });
        }
        Ok(AllowedSigners { entries })
    }

    /// Reads and parses a file.
    pub fn read(path: &Path) -> std::io::Result<AllowedSigners> {
        let text = std::fs::read_to_string(path)?;
        AllowedSigners::parse(&text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    /// The file text, one LF-terminated line per entry, keys with no comment.
    pub fn to_file(&self) -> String {
        let mut out = String::new();
        for e in &self.entries {
            out.push_str(&e.principals.join(","));
            if let Some(ns) = &e.namespaces {
                out.push_str(&format!(" namespaces=\"{}\"", ns.join(",")));
            }
            let mut key = e.key.clone();
            key.set_comment("");
            let line = key.to_openssh().unwrap_or_default();
            out.push(' ');
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }

    /// Whether `key` is trusted in `namespace`.
    pub fn trusts(&self, key: &ssh_key::public::KeyData, namespace: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.key.key_data() == key && e.allows(namespace))
    }

    /// Checks an armored SSHSIG over `msg`: well-formed, by a trusted key for `namespace`, valid.
    pub fn verify(&self, namespace: &str, msg: &[u8], armored: &[u8]) -> Result<(), VerifyError> {
        let sig = SshSig::from_pem(armored).map_err(|_| VerifyError::Malformed)?;
        if !self.trusts(sig.public_key(), namespace) {
            return Err(VerifyError::Untrusted);
        }
        if sig.namespace() != namespace {
            return Err(VerifyError::Bad);
        }
        let key = PublicKey::from(sig.public_key().clone());
        key.verify(namespace, msg, &sig)
            .map_err(|_| VerifyError::Bad)
    }
}

fn is_key_type(t: &str) -> bool {
    t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-")
}

/// Splits on whitespace outside double quotes.
fn split_tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => {
                quoted = !quoted;
                start.get_or_insert(i);
            }
            c if c.is_whitespace() && !quoted => {
                if let Some(s) = start.take() {
                    out.push(&line[s..i]);
                }
            }
            _ => {
                start.get_or_insert(i);
            }
        }
    }
    if let Some(s) = start {
        out.push(&line[s..]);
    }
    out
}

/// Splits an options token on commas outside double quotes.
fn split_options(opt: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, c) in opt.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&opt[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&opt[start..]);
    out
}

/// A commit object split into the payload git signs and its `gpgsig` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitCommit {
    /// The commit object without the `gpgsig` header (and its continuation lines).
    pub payload: Vec<u8>,
    /// The header's value, continuation lines joined with LF, ending in LF; `None` if unsigned.
    pub signature: Option<Vec<u8>>,
}

/// Splits a raw commit object as git does before `verify-commit`: the `gpgsig` header and its
/// continuation lines (those starting with a space) are removed from the header block.
pub fn split_commit(raw: &[u8]) -> SplitCommit {
    let mut payload = Vec::with_capacity(raw.len());
    let mut signature: Option<Vec<u8>> = None;
    let mut in_sig = false;
    let mut rest = raw;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |p| p + 1);
        let line = &rest[..end];
        rest = &rest[end..];
        if line == b"\n" {
            // end of headers: the message follows verbatim
            payload.extend_from_slice(line);
            payload.extend_from_slice(rest);
            break;
        }
        if in_sig && line.first() == Some(&b' ') {
            if let Some(s) = signature.as_mut() {
                s.extend_from_slice(&line[1..]);
            }
            continue;
        }
        in_sig = false;
        if let Some(v) = line.strip_prefix(b"gpgsig ")
            && signature.is_none()
        {
            signature = Some(v.to_vec());
            in_sig = true;
            continue;
        }
        payload.extend_from_slice(line);
    }
    if let Some(s) = signature.as_mut()
        && !s.ends_with(b"\n")
    {
        s.push(b'\n');
    }
    SplitCommit { payload, signature }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};

    /// The same key wrapped at `width` columns, as a file.
    fn key_file(width: usize) -> tempfile::NamedTempFile {
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
        let pem = PrivateKey::from(kp).to_openssh(LineEnding::LF).unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut text = String::from(OPENSSH_BEGIN);
        for chunk in body.as_bytes().chunks(width) {
            text.push('\n');
            text.push_str(std::str::from_utf8(chunk).unwrap());
        }
        text.push('\n');
        text.push_str(OPENSSH_END);
        text.push('\n');
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), text).unwrap();
        f
    }

    #[test]
    fn load_accepts_any_line_wrapping() {
        let want = signer().public_key();
        for width in [64, 70, 76] {
            let f = key_file(width);
            let got = Signer::load(f.path()).unwrap_or_else(|e| panic!("width {width}: {e}"));
            assert_eq!(got.public_key(), want, "width {width}");
        }
    }

    #[test]
    fn load_refuses_what_is_not_an_openssh_key() {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            f.path(),
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(matches!(Signer::load(f.path()), Err(SignError::NotEd25519)));
    }

    fn signer() -> Signer {
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
        Signer::from_key(PrivateKey::from(kp)).unwrap()
    }

    #[test]
    fn op_signature_round_trips_and_names_its_namespace() {
        let s = signer();
        let trusted = AllowedSigners::service(s.public_key());
        let sig = s.op(b"format: sigillr.op/v1\n").unwrap();
        assert!(sig.starts_with(b"-----BEGIN SSH SIGNATURE-----\n"));
        assert_eq!(
            trusted.verify(OP_NAMESPACE, b"format: sigillr.op/v1\n", &sig),
            Ok(())
        );
        assert_eq!(
            trusted.verify(OP_NAMESPACE, b"other", &sig),
            Err(VerifyError::Bad)
        );
        assert_eq!(
            trusted.verify(COMMIT_NAMESPACE, b"format: sigillr.op/v1\n", &sig),
            Err(VerifyError::Bad)
        );
        assert_eq!(
            AllowedSigners::new().verify(OP_NAMESPACE, b"x", &sig),
            Err(VerifyError::Untrusted)
        );
    }

    #[test]
    fn allowed_signers_round_trip() {
        let s = signer();
        let file = AllowedSigners::service(s.public_key()).to_file();
        assert!(file.starts_with("sigillr namespaces=\"git,sigillr-op\" ssh-ed25519 AAAA"));
        assert!(file.ends_with('\n') && file.lines().count() == 1);
        let parsed = AllowedSigners::parse(&format!("# c\n\n{file}")).unwrap();
        assert_eq!(parsed.to_file(), file);
        assert!(parsed.trusts(s.public_key().key_data(), "git"));
        assert!(!parsed.trusts(s.public_key().key_data(), "file"));
        assert!(AllowedSigners::parse("sigillr nonsense").is_err());
    }

    #[test]
    fn split_commit_removes_only_gpgsig() {
        let raw = b"tree abc\nparent def\nauthor a <a> 1 +0000\ncommitter a <a> 1 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n QUJD\n -----END SSH SIGNATURE-----\n\nmsg\n gpgsig x\n";
        let s = split_commit(raw);
        assert_eq!(
            s.payload,
            b"tree abc\nparent def\nauthor a <a> 1 +0000\ncommitter a <a> 1 +0000\n\nmsg\n gpgsig x\n"
        );
        assert_eq!(
            s.signature.unwrap(),
            b"-----BEGIN SSH SIGNATURE-----\nQUJD\n-----END SSH SIGNATURE-----\n"
        );
        assert_eq!(split_commit(b"tree a\n\nm").signature, None);
    }

    /// A fixed commit object without its `gpgsig` header, as `Signer::commit` signs it.
    const FIXTURE_COMMIT: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author sigillr <sigillr> 1764374400 +0000\n\
committer sigillr <sigillr> 1764374400 +0000\n\
\n\
register 7c3f2a\n";
    /// A fixed op file, as `Signer::op` signs it.
    const FIXTURE_OP: &[u8] = b"format: sigillr.op/v1\nop: register\nuser_id: 7c3f2a\n";

    #[test]
    fn signatures_are_unchanged_by_the_library_upgrade() {
        // The key comes from a fixed seed: a throwaway test key that protects nothing. The
        // fixtures were made with ssh-key 0.6.7 before the upgrade to 0.7 (DEF-015); Ed25519 is
        // deterministic, so any later library must produce the same bytes.
        let s = signer();
        let commit = s.sign(COMMIT_NAMESPACE, FIXTURE_COMMIT).unwrap();
        let op = s.op(FIXTURE_OP).unwrap();
        let want_commit = include_bytes!("../tests/all/fixtures/sshsig/commit.sig");
        let want_op = include_bytes!("../tests/all/fixtures/sshsig/op.sig");
        assert_eq!(commit.as_bytes(), want_commit, "commit signature changed");
        assert_eq!(op, want_op, "op signature changed");
        let trusted = AllowedSigners::service(s.public_key());
        assert_eq!(
            trusted.verify(COMMIT_NAMESPACE, FIXTURE_COMMIT, want_commit),
            Ok(())
        );
        assert_eq!(trusted.verify(OP_NAMESPACE, FIXTURE_OP, want_op), Ok(()));
    }

    #[test]
    fn signer_debug_is_redacted() {
        assert_eq!(format!("{:?}", signer()), "Signer(<redacted>)");
    }

    #[test]
    fn published_signers_lists_service_then_extra_keys() {
        let service = key_file(70);
        let extra_a = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[8u8; 32]));
        let extra_b = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[9u8; 32]));
        let pub_a = extra_a.public_key().to_openssh().unwrap();
        let pub_b = extra_b.public_key().to_openssh().unwrap();
        let extra = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            extra.path(),
            format!("# extra\nalice {pub_a}\nbob namespaces=\"git\" {pub_b} bob@laptop\n"),
        )
        .unwrap();

        let only = published_signers(service.path(), None).unwrap();
        assert_eq!(only.len(), 1);
        let got = published_signers(service.path(), Some(extra.path())).unwrap();
        let roles: Vec<SignerRole> = got.iter().map(|s| s.role).collect();
        assert_eq!(
            roles,
            [SignerRole::Service, SignerRole::Extra, SignerRole::Extra]
        );
        assert_eq!(got[0], only[0]);
        let want = signer().public_key();
        assert_eq!(got[0].key, want.to_openssh().unwrap());
        assert_eq!(
            got[0].allowed_signers_line,
            format!("sigillr namespaces=\"git,sigillr-op\" {}", got[0].key)
        );
        assert_eq!(got[1].key, pub_a);
        assert_eq!(got[2].key, pub_b);
        assert!(!got[2].key.contains("bob@laptop"));
        for s in &got {
            let fp = s.fingerprint.strip_prefix("SHA256:").expect("SHA256: form");
            assert_eq!(fp.len(), 43, "unpadded base64 of 32 bytes: {fp}");
            let parsed = AllowedSigners::parse(&s.allowed_signers_line).unwrap();
            assert_eq!(parsed.entries().len(), 1);
            assert_eq!(
                parsed.entries()[0].key.key_data(),
                PublicKey::from_openssh(&s.key).unwrap().key_data()
            );
        }
        // The fingerprint is the one `ssh-keygen -lf` prints, where ssh-keygen is installed.
        let pubfile = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(pubfile.path(), format!("{}\n", got[1].key)).unwrap();
        if let Ok(out) = run_tool(
            std::process::Command::new("ssh-keygen")
                .arg("-lf")
                .arg(pubfile.path()),
            TOOL_TIMEOUT,
        ) && out.status.success()
        {
            let text = String::from_utf8(out.stdout).unwrap();
            assert_eq!(
                text.split_whitespace().nth(1),
                Some(got[1].fingerprint.as_str())
            );
        }
        assert!(published_signers(extra.path(), None).is_err());
    }
}
