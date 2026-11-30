//! Signing keys bound by signing a challenge (FEAT-041): SSH keys ([`ssh`]) and, later, GPG keys.
//!
//! Only public keys and signatures are ever handled here; no private key is received or stored.

pub mod bind;
pub mod challenge;
pub mod ssh;

use sigillr_model::KeyType;
use sigillr_telemetry::SigningKeyKind;
use time::Duration;

/// The kind of signing key a challenge and a bind are for. An enum, so a later kind adds a
/// variant and no migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningKind {
    /// An SSH key (`ssh-keygen -Y sign`).
    Ssh,
}

impl SigningKind {
    /// The text stored in `key_challenges.kind` and shown in the challenge message.
    pub const fn as_str(self) -> &'static str {
        match self {
            SigningKind::Ssh => "ssh",
        }
    }

    /// Reads [`SigningKind::as_str`]'s text; `None` for anything else.
    pub fn parse(s: &str) -> Option<SigningKind> {
        match s {
            "ssh" => Some(SigningKind::Ssh),
            _ => None,
        }
    }

    /// The registry's key type for this kind.
    pub const fn key_type(self) -> KeyType {
        match self {
            SigningKind::Ssh => KeyType::Ssh,
        }
    }

    /// The metrics label.
    pub const fn label(self) -> SigningKeyKind {
        match self {
            SigningKind::Ssh => SigningKeyKind::Ssh,
        }
    }
}

/// The default of `SIGILLR_KEY_CHALLENGE_TTL` (a placeholder: long enough to copy, sign and paste).
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::minutes(10);
/// The default of `SIGILLR_KEY_CHALLENGES_PER_HOUR` (a placeholder, to bound abuse).
pub const DEFAULT_CHALLENGES_PER_HOUR: u32 = 10;
/// The default of `SIGILLR_MAX_KEYS_PER_IDENTITY` (a placeholder, bounds the record's size).
pub const DEFAULT_MAX_KEYS_PER_IDENTITY: usize = 20;
/// The default key policy: `SIGILLR_KEY_MIN_RSA_BITS`, `SIGILLR_KEY_MAX_BYTES`,
/// `SIGILLR_SIG_MAX_BYTES`.
pub const DEFAULT_KEY_POLICY: KeyPolicy = KeyPolicy {
    min_rsa_bits: 3072,
    max_key_bytes: 65536,
    max_sig_bytes: 8192,
};

/// The signing-key settings (a field of [`crate::AccountConfig`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeysConfig {
    /// The instance named in every challenge: `SIGILLR_PUBLIC_ORIGIN`, set by the service.
    pub instance: String,
    /// How long a challenge is accepted (`SIGILLR_KEY_CHALLENGE_TTL`).
    pub challenge_ttl: Duration,
    /// Challenges one identity may be issued per hour (`SIGILLR_KEY_CHALLENGES_PER_HOUR`).
    pub challenges_per_hour: u32,
    /// Keys one identity may hold, of every type and status (`SIGILLR_MAX_KEYS_PER_IDENTITY`).
    pub max_keys: usize,
    /// The size and strength limits.
    pub policy: KeyPolicy,
}

impl Default for SigningKeysConfig {
    fn default() -> Self {
        SigningKeysConfig {
            instance: String::new(),
            challenge_ttl: DEFAULT_CHALLENGE_TTL,
            challenges_per_hour: DEFAULT_CHALLENGES_PER_HOUR,
            max_keys: DEFAULT_MAX_KEYS_PER_IDENTITY,
            policy: DEFAULT_KEY_POLICY,
        }
    }
}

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
