//! SSH signing keys: parse an OpenSSH public key line under the [`KeyPolicy`], and verify an
//! `ssh-keygen -Y sign` signature (namespace `sigillr`) over the challenge message.
//!
//! Accepted: `ssh-ed25519`, `ecdsa-sha2-nistp256|384|521` and `ssh-rsa` at or above the RSA floor.
//! Refused: `sk-*` security-key types, SSH certificates (`*-cert-v01@openssh.com`) and DSA. The
//! comment is dropped, because it often holds an email address.

use sigillr_model::Fingerprint;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, PublicKey, SshSig};

use super::{KeyError, KeyPolicy};

/// The SSHSIG namespace every challenge signature must carry.
pub const NAMESPACE: &str = "sigillr";

/// A parsed, accepted SSH public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKey {
    /// SHA-256 over the SSH wire-format key blob.
    pub fingerprint: Fingerprint,
    /// The SSH algorithm name, e.g. `ssh-ed25519`.
    pub algorithm: String,
    /// The key as one OpenSSH line, comment stripped.
    pub openssh: String,
    /// The RSA modulus size; `None` for the fixed-size types.
    pub bits: Option<u32>,
}

/// Parses one OpenSSH public key line (`<type> <base64> [comment]`) and applies the policy.
///
/// # Errors
/// [`KeyError::TooLarge`] past `max_key_bytes`; [`KeyError::UnsupportedAlgorithm`] for
/// security-key, certificate, DSA and unknown types; [`KeyError::RsaTooSmall`] below
/// `min_rsa_bits`; [`KeyError::Malformed`] when the line does not parse.
pub fn parse_ssh(line: &str, policy: &KeyPolicy) -> Result<SshKey, KeyError> {
    if line.len() > policy.max_key_bytes {
        return Err(KeyError::TooLarge);
    }
    let line = line.trim();
    let name = line
        .split_ascii_whitespace()
        .next()
        .ok_or(KeyError::Malformed)?;
    if refused_name(name) {
        return Err(KeyError::UnsupportedAlgorithm(name.to_owned()));
    }
    let parsed = PublicKey::from_openssh(line).map_err(|_| KeyError::Malformed)?;
    let key_data = parsed.key_data().clone();
    let bits = match &key_data {
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) => None,
        KeyData::Rsa(rsa) => {
            let bits = rsa.key_size();
            if bits < policy.min_rsa_bits {
                return Err(KeyError::RsaTooSmall(bits));
            }
            Some(bits)
        }
        other => {
            return Err(KeyError::UnsupportedAlgorithm(
                other.algorithm().as_str().to_owned(),
            ));
        }
    };
    let algorithm = key_data.algorithm().as_str().to_owned();
    let stripped = PublicKey::new(key_data, "");
    let blob = stripped.to_bytes().map_err(|_| KeyError::Malformed)?;
    let openssh = stripped
        .to_openssh()
        .map_err(|_| KeyError::Malformed)?
        .trim_end()
        .to_owned();
    Ok(SshKey {
        fingerprint: Fingerprint::of_ssh_blob(&blob),
        algorithm,
        openssh,
        bits,
    })
}

/// Verifies an armored `SSH SIGNATURE` over `message` (its exact bytes) by `key`, in namespace
/// [`NAMESPACE`], with hash `sha256` or `sha512`.
///
/// # Errors
/// [`KeyError::Malformed`] when the signature does not parse; [`KeyError::WrongNamespace`];
/// [`KeyError::HashTooWeak`] for an `ssh-rsa` (SHA-1) signature; [`KeyError::KeyMismatch`] when
/// the signature embeds another key; [`KeyError::SignatureInvalid`] when it does not verify.
pub fn verify_ssh(key: &SshKey, message: &str, armored_sig: &str) -> Result<(), KeyError> {
    let sig = SshSig::from_pem(armored_sig.trim()).map_err(|_| KeyError::Malformed)?;
    if sig.namespace() != NAMESPACE {
        return Err(KeyError::WrongNamespace);
    }
    if matches!(sig.algorithm(), Algorithm::Rsa { hash: None }) {
        return Err(KeyError::HashTooWeak);
    }
    let public = PublicKey::from_openssh(&key.openssh).map_err(|_| KeyError::Malformed)?;
    if public.key_data() != sig.public_key() {
        return Err(KeyError::KeyMismatch);
    }
    public
        .verify(NAMESPACE, message.as_bytes(), &sig)
        .map_err(|e| match e {
            ssh_key::Error::Namespace => KeyError::WrongNamespace,
            ssh_key::Error::PublicKey => KeyError::KeyMismatch,
            _ => KeyError::SignatureInvalid,
        })
}

/// Type names refused before parsing: security keys, certificates and DSA.
fn refused_name(name: &str) -> bool {
    name.starts_with("sk-") || name.ends_with("-cert-v01@openssh.com") || name == "ssh-dss"
}
