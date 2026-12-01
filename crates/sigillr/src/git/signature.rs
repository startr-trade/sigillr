//! The kind of a commit's signature and the in-process check of an SSH signature (FTR-005).
//!
//! A commit signature is untrusted input: nothing here panics on any input (`git_parsers_do_not_panic`).

use sigillr_model::Fingerprint;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, EcdsaCurve, PublicKey, SshSig};

/// The namespace git signs commits in.
const NAMESPACE: &str = "git";

/// What signed a commit, by the armor's first line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigKind {
    /// `-----BEGIN SSH SIGNATURE-----`.
    Ssh,
    /// `-----BEGIN PGP SIGNATURE-----`: not checked in this release.
    Pgp,
    /// `-----BEGIN SIGNED MESSAGE-----` (gpgsm): not checked.
    X509,
}

/// The kind of an armored signature, by its first non-empty line; `None` for any other armor.
pub fn kind(armored: &str) -> Option<SigKind> {
    match armored.lines().map(str::trim).find(|l| !l.is_empty())? {
        "-----BEGIN SSH SIGNATURE-----" => Some(SigKind::Ssh),
        "-----BEGIN PGP SIGNATURE-----" => Some(SigKind::Pgp),
        "-----BEGIN SIGNED MESSAGE-----" => Some(SigKind::X509),
        _ => None,
    }
}

/// The key a valid SSH signature was made with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSigner {
    /// `ssh:<hex>`: `Fingerprint::of_ssh_blob` of the embedded key's comment-free blob.
    pub fingerprint: String,
    /// The embedded key's algorithm name, such as `ssh-ed25519`.
    pub algorithm: String,
}

/// Why an SSH signature was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    #[error("the signature is not a well-formed SSH signature")]
    Malformed,
    #[error("the signature was made for namespace {0:?}, not \"git\"")]
    WrongNamespace(String),
    #[error("the signature uses ssh-rsa with SHA-1, which is refused")]
    WeakHash,
    #[error("the signing key's type {0} cannot be bound to an identity")]
    UnsupportedKey(String),
    #[error("the signature does not match the commit")]
    Invalid,
}

/// Verifies an armored SSH signature over `payload` in namespace `git`, with the key it embeds.
///
/// The key must be of a type FEAT-041 binds: ed25519, ECDSA on P-256, P-384 or P-521, or RSA (security
/// keys, certificates and DSA are [`SigError::UnsupportedKey`]). Whether that key is bound to anyone is
/// the caller's lookup.
pub fn verify_ssh(armored: &str, payload: &[u8]) -> Result<SshSigner, SigError> {
    let sig = SshSig::from_pem(armored.trim()).map_err(|_| SigError::Malformed)?;
    if sig.namespace() != NAMESPACE {
        return Err(SigError::WrongNamespace(clean(sig.namespace())));
    }
    if matches!(sig.algorithm(), Algorithm::Rsa { hash: None }) {
        return Err(SigError::WeakHash);
    }
    let key_data = sig.public_key().clone();
    let bindable = match &key_data {
        KeyData::Ed25519(_) | KeyData::Rsa(_) => true,
        KeyData::Ecdsa(k) => matches!(
            k.curve(),
            EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521
        ),
        _ => false,
    };
    let algorithm = key_data.algorithm().as_str().to_owned();
    if !bindable {
        return Err(SigError::UnsupportedKey(clean(&algorithm)));
    }
    let public = PublicKey::new(key_data, "");
    public
        .verify(NAMESPACE, payload, &sig)
        .map_err(|_| SigError::Invalid)?;
    let blob = public.to_bytes().map_err(|_| SigError::Malformed)?;
    Ok(SshSigner {
        fingerprint: Fingerprint::of_ssh_blob(&blob).to_string(),
        algorithm,
    })
}

/// Replaces control characters, so a value from a signature cannot break an output line.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signed once with `ssh-keygen -Y sign` and an ed25519 key made for this test.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID2pyVLv/qjGvV6NtdoHKCRha8w4xsHD2JoAbSa40Sbw";
    const MESSAGE: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor a <a@example.invalid> 0 +0000\n\nsigned\n";
    const SIG_FILE: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgPanJUu/+qMa9Xo212gcoJGFrzD
jGwcPYmgBtJrjRJvAAAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUx
OQAAAEC39gqgvJuALdyFPJoqlFMM3LQkEuafh08cyaddsl2VqDah9GW499suoQNK5XbOi+
+vTPaDTElhmWu/9hksawAC
-----END SSH SIGNATURE-----
";
    const SIG_GIT: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgPanJUu/+qMa9Xo212gcoJGFrzD
jGwcPYmgBtJrjRJvAAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQK+5J8+fjKs2uyQQpdsoGTF/S3t2Aa5F+EHmx9Rm1pdQne0O/IhYFaJH2JJMTU9Yof
tTeFaiSVQhfkwHigIi8As=
-----END SSH SIGNATURE-----
";

    fn fp_of(text: &str) -> String {
        let k = PublicKey::from_openssh(text).unwrap();
        Fingerprint::of_ssh_blob(&PublicKey::new(k.key_data().clone(), "").to_bytes().unwrap())
            .to_string()
    }

    #[test]
    fn verify_ssh_refuses_wrong_namespace_and_tampering() {
        let ok = verify_ssh(SIG_GIT, MESSAGE).unwrap();
        assert_eq!(ok.fingerprint, fp_of(KEY));
        assert_eq!(ok.algorithm, "ssh-ed25519");

        assert_eq!(
            verify_ssh(SIG_FILE, MESSAGE),
            Err(SigError::WrongNamespace("file".into()))
        );
        let mut changed = MESSAGE.to_vec();
        let i = changed.len() - 2;
        changed[i] ^= 1;
        assert_eq!(verify_ssh(SIG_GIT, &changed), Err(SigError::Invalid));
        assert_eq!(
            verify_ssh("not a signature", MESSAGE),
            Err(SigError::Malformed)
        );
    }

    #[test]
    fn kind_reads_the_first_armor_line() {
        assert_eq!(kind(SIG_GIT), Some(SigKind::Ssh));
        assert_eq!(
            kind("\n-----BEGIN PGP SIGNATURE-----\nx\n"),
            Some(SigKind::Pgp)
        );
        assert_eq!(
            kind("-----BEGIN SIGNED MESSAGE-----\n"),
            Some(SigKind::X509)
        );
        assert_eq!(kind("hello"), None);
        assert_eq!(kind(""), None);
    }
}
