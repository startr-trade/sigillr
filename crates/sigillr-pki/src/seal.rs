//! Sealing secrets at rest (signing keys, TOTP secrets) under a key the private store never holds.
//!
//! [`LocalSealer`] is AES-256-GCM under a 32-byte key from the environment (`SIGILLR_SEAL_KEY`),
//! scheme `local-aesgcm-v1`: `bytes = nonce(12, random) || ciphertext || tag(16)`, with
//! `AAD = purpose name || 0x00 || context`, so a sealed value opens only for the purpose and the
//! context (a key id, a user id) it was sealed for. FEAT-032 adds a `TransitSealer` (kind Kms).

use async_trait::async_trait;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::crypto;

/// What a sealed value is, bound into its AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealPurpose {
    /// An OIDC signing key's PKCS#8 DER (context: its kid).
    SigningKey,
    /// A TOTP secret (context: the user id).
    TotpSecret,
    /// A passkey's public key (FTR-010; context: `user_id || 0x00 || credential_id`). Sealed for
    /// integrity, so a database writer cannot substitute a key.
    PasskeyKey,
}

impl SealPurpose {
    /// The name bound into the AAD, the variant's name (as FEAT-032's Transit sealer spells it).
    /// Stable: changing it makes every sealed value unopenable.
    pub fn name(self) -> &'static str {
        match self {
            Self::SigningKey => "SigningKey",
            Self::TotpSecret => "TotpSecret",
            Self::PasskeyKey => "PasskeyKey",
        }
    }
}

/// Where the sealing key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealerKind {
    /// In this process's memory, from the environment.
    Local,
    /// In an external key service (FEAT-032).
    Kms,
}

/// A sealed value and the scheme that opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The scheme, stored beside the bytes (`local-aesgcm-v1`, `transit-v1`).
    pub scheme: String,
    /// The sealed bytes.
    pub bytes: Vec<u8>,
}

/// Why sealing or opening failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The sealing key is not 32 bytes of standard base64.
    #[error("the sealing key must be 32 bytes, base64-encoded")]
    BadKey,
    /// This sealer does not open values of that scheme.
    #[error("this sealer does not open scheme {0:?}")]
    WrongScheme(String),
    /// The value does not authenticate for this purpose and context, or is truncated.
    #[error("the sealed value does not open for this purpose and context")]
    Open,
    /// The sealer cannot be reached (an external key service).
    #[error("the sealer is unavailable")]
    Unavailable,
}

/// Seals and opens secrets at rest.
#[async_trait]
pub trait Sealer: Send + Sync {
    /// Where the key lives.
    fn kind(&self) -> SealerKind;
    /// Seals `plaintext` for `purpose` and `context`.
    async fn seal(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, SealError>;
    /// Opens `sealed`, which must have been sealed for the same `purpose` and `context`.
    async fn open(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError>;
}

/// The scheme [`LocalSealer`] writes and opens.
pub const LOCAL_SCHEME: &str = "local-aesgcm-v1";

const NONCE_LEN: usize = 12;

/// AES-256-GCM under a key held in memory.
pub struct LocalSealer {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for LocalSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSealer").finish_non_exhaustive()
    }
}

impl LocalSealer {
    /// The sealer for a 32-byte key in standard base64 (`SIGILLR_SEAL_KEY`).
    pub fn from_base64(b64: &str) -> Result<Self, SealError> {
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| SealError::BadKey)?,
        );
        let mut key = Zeroizing::new([0u8; 32]);
        if raw.len() != key.len() {
            return Err(SealError::BadKey);
        }
        key.copy_from_slice(&raw);
        Ok(Self { key })
    }

    fn aad(purpose: SealPurpose, context: &[u8]) -> Vec<u8> {
        let name = purpose.name().as_bytes();
        let mut aad = Vec::with_capacity(name.len() + 1 + context.len());
        aad.extend_from_slice(name);
        aad.push(0);
        aad.extend_from_slice(context);
        aad
    }
}

#[async_trait]
impl Sealer for LocalSealer {
    fn kind(&self) -> SealerKind {
        SealerKind::Local
    }

    async fn seal(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, SealError> {
        let nonce = crypto::random_bytes::<NONCE_LEN>();
        let ct = crypto::aes256gcm_seal(&self.key, &nonce, &Self::aad(purpose, context), plaintext);
        let mut bytes = Vec::with_capacity(NONCE_LEN + ct.len());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ct);
        Ok(Sealed {
            scheme: LOCAL_SCHEME.to_owned(),
            bytes,
        })
    }

    async fn open(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        if sealed.scheme != LOCAL_SCHEME {
            return Err(SealError::WrongScheme(sealed.scheme.clone()));
        }
        if sealed.bytes.len() < NONCE_LEN + crypto::AES_GCM_TAG_LEN {
            return Err(SealError::Open);
        }
        let (nonce, ct) = sealed.bytes.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| SealError::Open)?;
        crypto::aes256gcm_open(&self.key, &nonce, &Self::aad(purpose, context), ct)
            .map_err(|_| SealError::Open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    #[tokio::test]
    async fn local_seal_round_trip_and_wrong_context_fails() {
        let sealer = LocalSealer::from_base64(KEY).unwrap();
        assert_eq!(sealer.kind(), SealerKind::Local);
        let sealed = sealer
            .seal(SealPurpose::SigningKey, b"kid-1", b"pkcs8")
            .await
            .unwrap();
        assert_eq!(sealed.scheme, LOCAL_SCHEME);
        assert_eq!(sealed.bytes.len(), 12 + 5 + 16);
        let opened = sealer
            .open(SealPurpose::SigningKey, b"kid-1", &sealed)
            .await
            .unwrap();
        assert_eq!(&opened[..], b"pkcs8");

        // A fresh nonce each time.
        let again = sealer
            .seal(SealPurpose::SigningKey, b"kid-1", b"pkcs8")
            .await
            .unwrap();
        assert_ne!(again.bytes, sealed.bytes);

        // Wrong context, wrong purpose, wrong key, wrong scheme, truncated: all refused.
        assert_eq!(
            sealer
                .open(SealPurpose::SigningKey, b"kid-2", &sealed)
                .await,
            Err(SealError::Open)
        );
        assert_eq!(
            sealer
                .open(SealPurpose::TotpSecret, b"kid-1", &sealed)
                .await,
            Err(SealError::Open)
        );
        let other =
            LocalSealer::from_base64(&base64::engine::general_purpose::STANDARD.encode([1u8; 32]))
                .unwrap();
        assert_eq!(
            other.open(SealPurpose::SigningKey, b"kid-1", &sealed).await,
            Err(SealError::Open)
        );
        let renamed = Sealed {
            scheme: "transit-v1".into(),
            bytes: sealed.bytes.clone(),
        };
        assert_eq!(
            sealer
                .open(SealPurpose::SigningKey, b"kid-1", &renamed)
                .await,
            Err(SealError::WrongScheme("transit-v1".into()))
        );
        let short = Sealed {
            scheme: LOCAL_SCHEME.into(),
            bytes: sealed.bytes[..20].to_vec(),
        };
        assert_eq!(
            sealer.open(SealPurpose::SigningKey, b"kid-1", &short).await,
            Err(SealError::Open)
        );
    }

    #[tokio::test]
    async fn aad_is_variant_name_nul_context() {
        // The sealed bytes open under the literal AAD, so the format is pinned end to end.
        let sealer = LocalSealer::from_base64(KEY).unwrap();
        let raw: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(KEY)
            .unwrap()
            .try_into()
            .unwrap();
        for (purpose, aad) in [
            (SealPurpose::SigningKey, &b"SigningKey\0ctx"[..]),
            (SealPurpose::TotpSecret, &b"TotpSecret\0ctx"[..]),
        ] {
            let sealed = sealer.seal(purpose, b"ctx", b"secret").await.unwrap();
            let (nonce, ct) = sealed.bytes.split_at(12);
            let opened = crypto::aes256gcm_open(&raw, nonce.try_into().unwrap(), aad, ct).unwrap();
            assert_eq!(&opened[..], b"secret");
        }
        assert_eq!(
            LocalSealer::aad(SealPurpose::SigningKey, b"kid-1"),
            b"SigningKey\0kid-1".to_vec()
        );
        assert_eq!(
            LocalSealer::aad(SealPurpose::TotpSecret, b"u1"),
            b"TotpSecret\0u1".to_vec()
        );
    }

    #[test]
    fn from_base64_refuses_wrong_length_and_garbage() {
        assert!(matches!(
            LocalSealer::from_base64("AAEC"),
            Err(SealError::BadKey)
        ));
        assert!(matches!(
            LocalSealer::from_base64("not base64!"),
            Err(SealError::BadKey)
        ));
    }

    #[test]
    fn passkey_purpose_name_stable() {
        assert_eq!(SealPurpose::PasskeyKey.name(), "PasskeyKey");
        assert_eq!(
            LocalSealer::aad(SealPurpose::PasskeyKey, b"u1\0cred"),
            b"PasskeyKey\0u1\0cred".to_vec()
        );
    }
}
