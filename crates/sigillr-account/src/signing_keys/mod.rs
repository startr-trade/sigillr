//! Signing keys bound by signing a challenge (FEAT-041): SSH keys ([`ssh`]) and, later, GPG keys.
//!
//! Only public keys and signatures are ever handled here; no private key is received or stored.

pub mod ssh;

/// Size and strength limits applied to submitted keys and signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPolicy {
    /// The smallest RSA modulus accepted, in bits (`SIGILLR_KEY_MIN_RSA_BITS`).
    pub min_rsa_bits: u32,
    /// The largest public key accepted, in bytes (`SIGILLR_KEY_MAX_BYTES`).
    pub max_key_bytes: usize,
    /// The largest signature accepted, in bytes (`SIGILLR_SIG_MAX_BYTES`).
    pub max_sig_bytes: usize,
}

/// Why a submitted key or signature was refused. Carries no key or signature bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The key or signature does not parse.
    #[error("the key or signature is malformed")]
    Malformed,
    /// The key type is not accepted (security-key, certificate, DSA or unknown types).
    #[error("key type {0} is not accepted")]
    UnsupportedAlgorithm(String),
    /// An RSA key smaller than the policy's floor; carries its size in bits.
    #[error("RSA key of {0} bits is below the accepted minimum")]
    RsaTooSmall(u32),
    /// The key has expired.
    #[error("the key has expired")]
    Expired,
    /// The key carries a revocation.
    #[error("the key is revoked")]
    Revoked,
    /// The key has no signing-capable key.
    #[error("the key has no signing-capable key")]
    NoSigningKey,
    /// The signature does not verify over the challenge.
    #[error("the signature does not verify")]
    SignatureInvalid,
    /// The signature was made for another namespace than `sigillr`.
    #[error("the signature was made for another namespace")]
    WrongNamespace,
    /// The signature was made by another key than the one submitted.
    #[error("the signature was made by another key")]
    KeyMismatch,
    /// The key or signature exceeds the policy's size limit.
    #[error("the key or signature is too large")]
    TooLarge,
    /// The signature uses a hash weaker than SHA-256.
    #[error("the signature uses a hash weaker than SHA-256")]
    HashTooWeak,
}
