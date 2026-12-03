//! SSH signature handling: the armour, the namespace, the hash, the embedded key, and the
//! registry's fingerprint form.

use ssh_key::public::KeyData;
use ssh_key::{Algorithm, HashAlg, PublicKey, SshSig};

use super::error::DelegationError;

/// The largest signature armour read, in bytes. An RSA-4096 armour is about 1.8 KiB.
pub(crate) const MAX_SIGNATURE_BYTES: usize = 8192;

/// The smallest RSA modulus bound, in bits, as the registry binds it.
const MIN_RSA_BITS: u32 = 3072;

/// Why a signature did not pass [`verify_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigFault {
    /// Signed in another namespace.
    Namespace,
    /// An `ssh-rsa` (SHA-1) signature.
    WeakHash,
    /// The signature embeds another key than the one expected.
    KeyMismatch,
    /// The signature does not verify.
    Invalid,
}

/// Parses an SSHSIG armour (`-----BEGIN SSH SIGNATURE-----`), at most
/// [`MAX_SIGNATURE_BYTES`].
pub(crate) fn parse_armour(text: &str) -> Result<SshSig, DelegationError> {
    if text.len() > MAX_SIGNATURE_BYTES {
        return Err(DelegationError::malformed(format!(
            "the signature is larger than {MAX_SIGNATURE_BYTES} bytes"
        )));
    }
    SshSig::from_pem(text.trim())
        .map_err(|_| DelegationError::malformed("the signature is not an SSH signature armour"))
}

/// Checks `sig` over `msg`: made in namespace `ns`, not an `ssh-rsa` (SHA-1) signature,
/// embedding `key`, and verifying by it.
pub(crate) fn verify_in(
    ns: &str,
    key: &PublicKey,
    msg: &[u8],
    sig: &SshSig,
) -> Result<(), SigFault> {
    if sig.namespace() != ns {
        return Err(SigFault::Namespace);
    }
    if matches!(sig.algorithm(), Algorithm::Rsa { hash: None }) {
        return Err(SigFault::WeakHash);
    }
    if key.key_data() != sig.public_key() {
        return Err(SigFault::KeyMismatch);
    }
    key.verify(ns, msg, sig).map_err(|_| SigFault::Invalid)
}

/// The registry's fingerprint of `key`: `ssh:` and the lower-case hex of SHA-256 over the
/// comment-free SSH public key blob.
pub(crate) fn registry_fingerprint(key: &PublicKey) -> String {
    key_data_fingerprint(key.key_data())
}

/// [`registry_fingerprint`] over the key data alone.
pub(crate) fn key_data_fingerprint(key: &KeyData) -> String {
    let fp = key.fingerprint(HashAlg::Sha256);
    let mut out = String::with_capacity(4 + 64);
    out.push_str("ssh:");
    for b in fp.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parses a delegate key: an OpenSSH public key line `<algorithm> <base64>` with no comment,
/// of a type the registry binds (Ed25519, ECDSA P-256/384/521, RSA of at least 3072 bits).
pub(crate) fn delegate_key(line: &str) -> Result<PublicKey, DelegationError> {
    let mut fields = line.split(' ');
    let (Some(name), Some(_), None) = (fields.next(), fields.next(), fields.next()) else {
        return Err(DelegationError::malformed(
            "the delegate key is not `<algorithm> <base64>` with no comment",
        ));
    };
    if refused_name(name) {
        return Err(DelegationError::DelegateKeyNotAllowed {
            algorithm: name.to_owned(),
        });
    }
    let key = PublicKey::from_openssh(line)
        .map_err(|_| DelegationError::malformed("the delegate key is not an OpenSSH public key"))?;
    if key.algorithm().as_str() != name {
        return Err(DelegationError::malformed(
            "the delegate key's name does not match its data",
        ));
    }
    match key.key_data() {
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) => Ok(key),
        KeyData::Rsa(rsa) if rsa.key_size() >= MIN_RSA_BITS => Ok(key),
        KeyData::Rsa(rsa) => Err(DelegationError::DelegateKeyNotAllowed {
            algorithm: format!("ssh-rsa of {} bits", rsa.key_size()),
        }),
        other => Err(DelegationError::DelegateKeyNotAllowed {
            algorithm: other.algorithm().as_str().to_owned(),
        }),
    }
}

/// Type names refused before parsing: security keys, certificates and DSA.
fn refused_name(name: &str) -> bool {
    name.starts_with("sk-") || name.ends_with("-cert-v01@openssh.com") || name == "ssh-dss"
}

#[cfg(test)]
mod tests {
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::public::RsaPublicKey;
    use ssh_key::{LineEnding, Mpint, Signature};

    use super::*;

    fn ed25519(seed: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_seed(&[seed; 32])
    }

    #[test]
    fn delegation_fingerprint_matches_registry_form() {
        let key = PublicKey::new(KeyData::from(ed25519(7).public), "a comment");
        let blob = ssh_key::encoding::Encode::encode_vec(key.key_data()).unwrap();
        let registry = sigillr_model::Fingerprint::of_ssh_blob(&blob).to_string();
        assert_eq!(registry_fingerprint(&key), registry);
        assert!(registry.starts_with("ssh:"));
        assert_eq!(registry.len(), 4 + 64);
    }

    #[test]
    fn rsa_sha1_signature_refused() {
        // An RSA-3072 public key from a fixed modulus: the refusal comes before any
        // verification, so the modulus need not belong to a private key.
        let mut n = vec![0xc5u8; 384];
        n[383] = 0x01;
        let rsa = RsaPublicKey::new(
            Mpint::from_positive_bytes(&[0x01, 0x00, 0x01]),
            Mpint::from_positive_bytes(&n),
        )
        .unwrap();
        let key = PublicKey::new(KeyData::Rsa(rsa), "");
        let sig = SshSig::new(
            key.key_data().clone(),
            "file",
            HashAlg::Sha512,
            Signature::new(Algorithm::Rsa { hash: None }, vec![0x42; 384]).unwrap(),
        )
        .unwrap();
        let armour = sig.to_pem(LineEnding::LF).unwrap();
        let parsed = parse_armour(&armour).unwrap();
        assert_eq!(
            verify_in("file", &key, b"work", &parsed),
            Err(SigFault::WeakHash)
        );
    }

    #[test]
    fn delegate_key_policy() {
        let ed = PublicKey::new(KeyData::from(ed25519(1).public), "");
        let line = ed.to_openssh().unwrap();
        assert!(delegate_key(&line).is_ok());
        assert!(matches!(
            delegate_key(&format!("{line} comment")),
            Err(DelegationError::Malformed { .. })
        ));
        assert!(matches!(
            delegate_key("ssh-dss AAAA"),
            Err(DelegationError::DelegateKeyNotAllowed { .. })
        ));
        assert!(matches!(
            delegate_key("sk-ssh-ed25519@openssh.com AAAA"),
            Err(DelegationError::DelegateKeyNotAllowed { .. })
        ));
    }
}
