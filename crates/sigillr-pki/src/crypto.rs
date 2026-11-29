//! The crypto facade. This is the only module that names the crypto backend
//! (graviola, through `rustls-graviola`; Q-2): every other module and crate asks it.

use der::{Decode, Encode, asn1::AnyRef, asn1::UintRef};
use graviola::aead::AesGcm;
use graviola::hashing::{Hash, Sha256};
use graviola::signing::{ecdsa, eddsa, rsa};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use zeroize::Zeroizing;

pub use crate::provider::install_default_provider;

/// Why a signature check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The key or the algorithm identifier is not valid DER.
    #[error("malformed key or algorithm identifier")]
    Malformed,
    /// No supported algorithm matches this key and signature algorithm.
    #[error("unsupported key or signature algorithm")]
    UnsupportedAlgorithm,
    /// The signature does not verify.
    #[error("signature does not verify")]
    BadSignature,
    /// The backend could not generate a key or sign (no random source, or an internal failure).
    #[error("the crypto backend failed")]
    Backend,
    /// The ciphertext or its tag does not authenticate under this key, nonce and AAD.
    #[error("decryption failed")]
    Decrypt,
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(Sha256::hash(data).as_ref());
    out
}

/// SHA-1 of `data`. Only for OCSP CertIDs and responder key hashes, which RFC 5019 and RFC 6960
/// define over SHA-1; never for a signature or a fingerprint.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    sha1::Sha1::digest(data).into()
}

/// `N` bytes from the system's cryptographic random source.
///
/// # Panics
/// When the operating system has no random source, which leaves nothing safe to do.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    graviola::random::fill(&mut out).expect("the system random source failed");
    out
}

/// The rustls crypto provider sigillr uses everywhere (TLS, client certificates, signatures).
pub fn rustls_provider() -> CryptoProvider {
    rustls_graviola::default_provider()
}

/// The signature algorithms of the provider, for certificate path checks (rustls-webpki).
pub fn webpki_algorithms() -> WebPkiSupportedAlgorithms {
    rustls_provider().signature_verification_algorithms
}

/// Verifies `signature` over `message` with the key in `spki_der` (a DER SubjectPublicKeyInfo)
/// under the algorithm in `sig_alg_der` (a DER AlgorithmIdentifier).
pub fn verify_signature(
    spki_der: &[u8],
    sig_alg_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| CryptoError::Malformed)?;
    let key_alg = spki
        .algorithm
        .to_der()
        .map_err(|_| CryptoError::Malformed)?;
    let key_alg = contents(&key_alg)?;
    let sig_alg = contents(sig_alg_der)?;
    let public_key = spki.subject_public_key.raw_bytes();
    let alg = webpki_algorithms()
        .all
        .iter()
        .find(|a| {
            a.public_key_alg_id().as_ref() == key_alg && a.signature_alg_id().as_ref() == sig_alg
        })
        .copied()
        .ok_or(CryptoError::UnsupportedAlgorithm)?;
    verify_with(alg, public_key, message, signature)
}

fn verify_with(
    alg: &dyn SignatureVerificationAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    alg.verify_signature(public_key, message, signature)
        .map_err(|_| CryptoError::BadSignature)
}

/// The contents of a DER SEQUENCE (an AlgorithmIdentifier without its tag and length), which is
/// how rustls names algorithms.
fn contents(der: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(AnyRef::from_der(der)
        .map_err(|_| CryptoError::Malformed)?
        .value()
        .to_vec())
}

/// The signature algorithms a [`PrivateKey`] signs with (JOSE names in brackets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlg {
    /// ECDSA over P-256 with SHA-256, the signature raw `r || s` (ES256, RFC 7518 §3.4).
    EcdsaP256Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RS256, RFC 7518 §3.3).
    RsaPkcs1Sha256,
}

/// The RSA moduli sigillr generates; below 2048 bits is never offered (RFC 7518 §3.3).
pub const RSA_BITS_ALLOWED: [usize; 3] = [2048, 3072, 4096];

/// A private signing key (P-256 or RSA), held only in memory. It is never serialised except as
/// zeroized PKCS#8 DER ([`PrivateKey::to_pkcs8_der`]), which callers seal before storing.
pub struct PrivateKey(KeyInner);

enum KeyInner {
    P256(ecdsa::SigningKey<ecdsa::P256>),
    Rsa(Box<rsa::SigningKey>),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("alg", &self.alg())
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// A new random P-256 key.
    pub fn generate_p256() -> Result<Self, CryptoError> {
        ecdsa::SigningKey::<ecdsa::P256>::generate()
            .map(|k| Self(KeyInner::P256(k)))
            .map_err(|_| CryptoError::Backend)
    }

    /// A new random RSA key with a `bits`-bit modulus, one of [`RSA_BITS_ALLOWED`].
    pub fn generate_rsa(bits: usize) -> Result<Self, CryptoError> {
        if !RSA_BITS_ALLOWED.contains(&bits) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        let size = rsa::KeySize::try_from(bits).map_err(|_| CryptoError::UnsupportedAlgorithm)?;
        rsa::SigningKey::generate(size)
            .map(|k| Self(KeyInner::Rsa(Box::new(k))))
            .map_err(|_| CryptoError::Backend)
    }

    /// Decodes a PKCS#8 DER private key, P-256 or RSA (2048 bits or more).
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        if let Ok(k) = ecdsa::SigningKey::<ecdsa::P256>::from_pkcs8_der(der) {
            return Ok(Self(KeyInner::P256(k)));
        }
        let k = rsa::SigningKey::from_pkcs8_der(der).map_err(|_| CryptoError::Malformed)?;
        if k.modulus_len_bytes() * 8 < RSA_BITS_ALLOWED[0] {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok(Self(KeyInner::Rsa(Box::new(k))))
    }

    /// The key as PKCS#8 DER, in memory that is wiped on drop.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut buf = Zeroizing::new(vec![0u8; 8192]);
        let len = match &self.0 {
            KeyInner::P256(k) => k.to_pkcs8_der(&mut buf[..]).map(<[u8]>::len),
            KeyInner::Rsa(k) => k.to_pkcs8_der(&mut buf[..]).map(<[u8]>::len),
        }
        .map_err(|_| CryptoError::Backend)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// The algorithm this key signs with.
    pub fn alg(&self) -> SignatureAlg {
        match &self.0 {
            KeyInner::P256(_) => SignatureAlg::EcdsaP256Sha256,
            KeyInner::Rsa(_) => SignatureAlg::RsaPkcs1Sha256,
        }
    }

    /// The public half.
    pub fn public_key(&self) -> Result<PublicKey, CryptoError> {
        match &self.0 {
            KeyInner::P256(k) => {
                let mut buf = [0u8; 128];
                let spki = k.to_spki_der(&mut buf).map_err(|_| CryptoError::Backend)?;
                let spki =
                    SubjectPublicKeyInfoRef::from_der(spki).map_err(|_| CryptoError::Malformed)?;
                PublicKey::p256_from_uncompressed(spki.subject_public_key.raw_bytes())
            }
            KeyInner::Rsa(k) => {
                let mut buf = vec![0u8; 1100];
                let der = k
                    .public_key()
                    .to_pkcs1_der(&mut buf)
                    .map_err(|_| CryptoError::Backend)?
                    .to_vec();
                let pk = RsaPublicKeyDer::from_der(&der).map_err(|_| CryptoError::Malformed)?;
                Ok(PublicKey::Rsa {
                    n: pk.n.as_bytes().to_vec(),
                    e: pk.e.as_bytes().to_vec(),
                })
            }
        }
    }

    /// Signs `message` with this key's [`SignatureAlg`]: ES256 gives raw `r || s` (64 bytes),
    /// RS256 gives a signature as long as the modulus.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &self.0 {
            KeyInner::P256(k) => {
                let mut sig = [0u8; 64];
                k.sign::<Sha256>(&[message], &mut sig)
                    .map(<[u8]>::to_vec)
                    .map_err(|_| CryptoError::Backend)
            }
            KeyInner::Rsa(k) => {
                let mut sig = vec![0u8; k.modulus_len_bytes()];
                k.sign_pkcs1_sha256(&mut sig, message)
                    .map(<[u8]>::to_vec)
                    .map_err(|_| CryptoError::Backend)
            }
        }
    }

    /// Signs `message` with ES256 and returns the signature in DER (ASN.1 `Ecdsa-Sig-Value`), as
    /// a WebAuthn authenticator does (FTR-010's test authenticator). P-256 only; an RSA key is
    /// `UnsupportedAlgorithm`.
    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &self.0 {
            KeyInner::P256(k) => {
                let mut sig = [0u8; 80];
                k.sign_asn1::<Sha256>(&[message], &mut sig)
                    .map(<[u8]>::to_vec)
                    .map_err(|_| CryptoError::Backend)
            }
            KeyInner::Rsa(_) => Err(CryptoError::UnsupportedAlgorithm),
        }
    }
}

/// A public signing key, in the form JOSE serialises it (RFC 7518 §6.2, §6.3): unsigned
/// big-endian integers without leading zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// A P-256 point.
    P256 {
        /// The x coordinate, 32 bytes.
        x: [u8; 32],
        /// The y coordinate, 32 bytes.
        y: [u8; 32],
    },
    /// An RSA key.
    Rsa {
        /// The modulus.
        n: Vec<u8>,
        /// The public exponent.
        e: Vec<u8>,
    },
}

impl PublicKey {
    /// The key in a SubjectPublicKeyInfo DER: a P-256 or RSA key (FEAT-019, to compare a TLS
    /// client certificate's key with a client's registered JWKs). Every other key is
    /// `UnsupportedAlgorithm`.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, CryptoError> {
        const EC: &str = "1.2.840.10045.2.1";
        const P256: &str = "1.2.840.10045.3.1.7";
        const RSA: &str = "1.2.840.113549.1.1.1";
        let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|_| CryptoError::Malformed)?;
        let oid = spki.algorithm.oid.to_string();
        if oid == EC {
            let curve = spki
                .algorithm
                .parameters
                .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok())
                .map(|c| c.to_string());
            if curve.as_deref() != Some(P256) {
                return Err(CryptoError::UnsupportedAlgorithm);
            }
            Self::p256_from_uncompressed(spki.subject_public_key.raw_bytes())
        } else if oid == RSA {
            let bits = spki
                .subject_public_key
                .as_bytes()
                .ok_or(CryptoError::Malformed)?;
            let pk = RsaPublicKeyDer::from_der(bits).map_err(|_| CryptoError::Malformed)?;
            Ok(Self::Rsa {
                n: strip_leading_zeros(pk.n.as_bytes()),
                e: strip_leading_zeros(pk.e.as_bytes()),
            })
        } else {
            Err(CryptoError::UnsupportedAlgorithm)
        }
    }

    fn p256_from_uncompressed(point: &[u8]) -> Result<Self, CryptoError> {
        if point.len() != 65 || point[0] != 0x04 {
            return Err(CryptoError::Malformed);
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&point[1..33]);
        y.copy_from_slice(&point[33..]);
        Ok(Self::P256 { x, y })
    }

    /// The algorithm this key verifies.
    pub fn alg(&self) -> SignatureAlg {
        match self {
            Self::P256 { .. } => SignatureAlg::EcdsaP256Sha256,
            Self::Rsa { .. } => SignatureAlg::RsaPkcs1Sha256,
        }
    }

    /// The RSA modulus length in bits, or `None` for an EC key.
    pub fn rsa_bits(&self) -> Option<usize> {
        match self {
            Self::P256 { .. } => None,
            Self::Rsa { n, .. } => {
                let lead = n.iter().position(|b| *b != 0).unwrap_or(n.len());
                let n = &n[lead..];
                n.first()
                    .map(|b| (n.len() - 1) * 8 + (8 - b.leading_zeros() as usize))
            }
        }
    }

    /// Verifies `signature` over `message` (ES256 raw `r || s`, or RS256), refusing an RSA key
    /// under 2048 bits and a point not on the curve.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        match self {
            Self::P256 { x, y } => {
                let mut point = [0u8; 65];
                point[0] = 0x04;
                point[1..33].copy_from_slice(x);
                point[33..].copy_from_slice(y);
                let key = ecdsa::VerifyingKey::<ecdsa::P256>::from_x962_uncompressed(&point)
                    .map_err(|_| CryptoError::Malformed)?;
                key.verify::<Sha256>(&[message], signature)
                    .map_err(|_| CryptoError::BadSignature)
            }
            Self::Rsa { n, e } => {
                if self.rsa_bits().unwrap_or(0) < RSA_BITS_ALLOWED[0] {
                    return Err(CryptoError::UnsupportedAlgorithm);
                }
                let der = RsaPublicKeyDer {
                    n: UintRef::new(n).map_err(|_| CryptoError::Malformed)?,
                    e: UintRef::new(e).map_err(|_| CryptoError::Malformed)?,
                }
                .to_der()
                .map_err(|_| CryptoError::Malformed)?;
                let key =
                    rsa::VerifyingKey::from_pkcs1_der(&der).map_err(|_| CryptoError::Malformed)?;
                key.verify_pkcs1_sha256(signature, message)
                    .map_err(|_| CryptoError::BadSignature)
            }
        }
    }
}

/// Verifies an ES256 signature in DER (ASN.1 `Ecdsa-Sig-Value`, as WebAuthn §6.5.5 sends it) over
/// `message` (hashed with SHA-256 here) under a P-256 key given as an uncompressed SEC1 point
/// (65 bytes, `0x04 || x || y`). A point not on the curve is `Malformed` (FTR-010).
pub fn verify_es256_der(
    sec1_uncompressed: &[u8],
    message: &[u8],
    der_sig: &[u8],
) -> Result<(), CryptoError> {
    let key = ecdsa::VerifyingKey::<ecdsa::P256>::from_x962_uncompressed(sec1_uncompressed)
        .map_err(|_| CryptoError::Malformed)?;
    key.verify_asn1::<Sha256>(&[message], der_sig)
        .map_err(|_| CryptoError::BadSignature)
}

/// Whether `sec1_uncompressed` is a 65-byte uncompressed P-256 point on the curve (FTR-010).
pub fn es256_point_valid(sec1_uncompressed: &[u8]) -> bool {
    sec1_uncompressed.len() == 65
        && sec1_uncompressed[0] == 0x04
        && ecdsa::VerifyingKey::<ecdsa::P256>::from_x962_uncompressed(sec1_uncompressed).is_ok()
}

/// Verifies an Ed25519 signature (exactly 64 bytes) over `message` under the 32-byte public key
/// `public` (RFC 8032). A key that does not decode is `Malformed`; any other failure,
/// including a signature of the wrong length, is `BadSignature` (FTR-010).
pub fn verify_ed25519(public: &[u8], message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    if public.len() != 32 {
        return Err(CryptoError::Malformed);
    }
    let key = eddsa::Ed25519VerifyingKey::from_bytes(public).map_err(|_| CryptoError::Malformed)?;
    key.verify(sig, message)
        .map_err(|_| CryptoError::BadSignature)
}

/// An Ed25519 signing key held only in memory: the test authenticator's (FTR-010). Sigillr
/// itself never signs with Ed25519.
pub struct Ed25519Key(eddsa::Ed25519SigningKey);

impl std::fmt::Debug for Ed25519Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ed25519Key(…)")
    }
}

impl Ed25519Key {
    /// A new random key.
    pub fn generate() -> Result<Self, CryptoError> {
        eddsa::Ed25519SigningKey::generate()
            .map(Self)
            .map_err(|_| CryptoError::Backend)
    }

    /// The 32-byte public key.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.0.public_key().as_bytes()
    }

    /// The 64-byte signature of `m`.
    pub fn sign(&self, m: &[u8]) -> [u8; 64] {
        self.0.sign(m)
    }
}

/// `b` without leading zero bytes (JOSE's unsigned big-endian form); one zero for zero.
fn strip_leading_zeros(b: &[u8]) -> Vec<u8> {
    let start = b
        .iter()
        .position(|&x| x != 0)
        .unwrap_or(b.len().saturating_sub(1));
    b[start..].to_vec()
}

/// PKCS#1 RSAPublicKey (RFC 8017 appendix A.1.1).
#[derive(der::Sequence)]
struct RsaPublicKeyDer<'a> {
    n: UintRef<'a>,
    e: UintRef<'a>,
}

/// The AES-256-GCM tag length in bytes.
pub const AES_GCM_TAG_LEN: usize = 16;

/// AES-256-GCM encryption: returns `ciphertext || tag` (16-byte tag). The caller supplies a
/// nonce that is never reused with the same key (a random 96-bit one is fine for sealing).
pub fn aes256gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = AesGcm::new(key);
    let mut out = plaintext.to_vec();
    let mut tag = [0u8; AES_GCM_TAG_LEN];
    cipher.encrypt(nonce, aad, &mut out, &mut tag);
    out.extend_from_slice(&tag);
    out
}

/// AES-256-GCM decryption of `ciphertext || tag`, into memory that is wiped on drop.
pub fn aes256gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let split = ciphertext_and_tag
        .len()
        .checked_sub(AES_GCM_TAG_LEN)
        .ok_or(CryptoError::Decrypt)?;
    let (ct, tag) = ciphertext_and_tag.split_at(split);
    let cipher = AesGcm::new(key);
    let mut out = Zeroizing::new(ct.to_vec());
    cipher
        .decrypt(nonce, aad, &mut out, tag)
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_known_answer() {
        // SHA-256("abc"), FIPS 180-2 appendix B.1.
        assert_eq!(
            sigillr_model::id::to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha1_matches_the_known_answer() {
        // SHA-1("abc"), FIPS 180-2 appendix A.1.
        assert_eq!(
            sigillr_model::id::to_hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn random_bytes_differ() {
        assert_ne!(random_bytes::<16>(), random_bytes::<16>());
    }

    #[test]
    fn verify_signature_refuses_garbage() {
        assert_eq!(
            verify_signature(b"\x30\x00", b"\x30\x00", b"m", b"s"),
            Err(CryptoError::Malformed)
        );
    }

    #[test]
    fn p256_signs_raw_and_verifies_after_pkcs8_round_trip() {
        let key = PrivateKey::generate_p256().unwrap();
        assert_eq!(key.alg(), SignatureAlg::EcdsaP256Sha256);
        let sig = key.sign(b"message").unwrap();
        assert_eq!(sig.len(), 64);
        let again = PrivateKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()).unwrap();
        let public = again.public_key().unwrap();
        assert_eq!(public, key.public_key().unwrap());
        public.verify(b"message", &sig).unwrap();
        assert_eq!(
            public.verify(b"other", &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn rsa_2048_signs_and_verifies_after_pkcs8_round_trip() {
        let key = PrivateKey::generate_rsa(2048).unwrap();
        assert_eq!(key.alg(), SignatureAlg::RsaPkcs1Sha256);
        let sig = key.sign(b"message").unwrap();
        assert_eq!(sig.len(), 256);
        let again = PrivateKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()).unwrap();
        let public = again.public_key().unwrap();
        assert_eq!(public.rsa_bits(), Some(2048));
        match &public {
            PublicKey::Rsa { e, .. } => assert_eq!(e, &[1, 0, 1]),
            PublicKey::P256 { .. } => panic!("expected an RSA key"),
        }
        public.verify(b"message", &sig).unwrap();
        assert_eq!(
            public.verify(b"other", &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn rsa_refuses_small_moduli() {
        assert_eq!(
            PrivateKey::generate_rsa(1024).unwrap_err(),
            CryptoError::UnsupportedAlgorithm
        );
        let small = PublicKey::Rsa {
            n: vec![0xff; 128],
            e: vec![1, 0, 1],
        };
        assert_eq!(
            small.verify(b"m", &[0; 128]),
            Err(CryptoError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn aes256gcm_round_trips_and_refuses_tampering() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let sealed = aes256gcm_seal(&key, &nonce, b"aad", b"secret");
        assert_eq!(sealed.len(), 6 + AES_GCM_TAG_LEN);
        assert_eq!(
            &aes256gcm_open(&key, &nonce, b"aad", &sealed).unwrap()[..],
            b"secret"
        );
        assert_eq!(
            aes256gcm_open(&key, &nonce, b"other", &sealed),
            Err(CryptoError::Decrypt)
        );
        let mut flipped = sealed.clone();
        flipped[0] ^= 1;
        assert_eq!(
            aes256gcm_open(&key, &nonce, b"aad", &flipped),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            aes256gcm_open(&key, &nonce, b"aad", &[0; 4]),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn aes256gcm_matches_a_known_answer() {
        // NIST GCM test vector (gcmEncryptExtIV256.rsp, Count = 0, PTlen 128): key, IV, PT, CT, tag.
        let key: [u8; 32] = hex("31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = hex("0d18e06c7c725ac9e362e1ce").try_into().unwrap();
        let pt = hex("2db5168e932556f8089a0622981d017d");
        let sealed = aes256gcm_seal(&key, &nonce, b"", &pt);
        assert_eq!(
            sigillr_model::id::to_hex(&sealed),
            "fa4362189661d163fcd6a56d8bf0405ad636ac1bbedd5cc3ee727dc2ab4a9489"
        );
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn es256_der_roundtrip() {
        let key = PrivateKey::generate_p256().unwrap();
        let PublicKey::P256 { x, y } = key.public_key().unwrap() else {
            panic!("a P-256 key")
        };
        let mut point = [0u8; 65];
        point[0] = 0x04;
        point[1..33].copy_from_slice(&x);
        point[33..].copy_from_slice(&y);
        assert!(es256_point_valid(&point));
        let sig = key.sign_der(b"message").unwrap();
        assert_eq!(sig[0], 0x30, "a DER SEQUENCE");
        verify_es256_der(&point, b"message", &sig).unwrap();
        assert_eq!(
            verify_es256_der(&point, b"other", &sig),
            Err(CryptoError::BadSignature)
        );
        let raw = key.sign(b"message").unwrap();
        assert_eq!(
            verify_es256_der(&point, b"message", &raw),
            Err(CryptoError::BadSignature),
            "a raw r || s signature is not DER"
        );
        let rsa = PrivateKey::generate_rsa(2048).unwrap();
        assert_eq!(rsa.sign_der(b"m"), Err(CryptoError::UnsupportedAlgorithm));
    }

    #[test]
    fn es256_off_curve_point_invalid() {
        let key = PrivateKey::generate_p256().unwrap();
        let PublicKey::P256 { x, y } = key.public_key().unwrap() else {
            panic!("a P-256 key")
        };
        let mut point = [0u8; 65];
        point[0] = 0x04;
        point[1..33].copy_from_slice(&x);
        point[33..].copy_from_slice(&y);
        point[64] ^= 1;
        assert!(!es256_point_valid(&point));
        let sig = key.sign_der(b"m").unwrap();
        assert_eq!(
            verify_es256_der(&point, b"m", &sig),
            Err(CryptoError::Malformed)
        );
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed[1..].copy_from_slice(&x);
        assert!(!es256_point_valid(&compressed));
        assert!(!es256_point_valid(&[0u8; 65]));
    }

    #[test]
    fn ed25519_roundtrip() {
        let key = Ed25519Key::generate().unwrap();
        let sig = key.sign(b"message");
        verify_ed25519(&key.public_bytes(), b"message", &sig).unwrap();
        assert_eq!(
            verify_ed25519(&key.public_bytes(), b"message", &sig[..63]),
            Err(CryptoError::BadSignature)
        );
        assert_eq!(
            verify_ed25519(&key.public_bytes()[..31], b"message", &sig),
            Err(CryptoError::Malformed)
        );
    }

    #[test]
    fn ed25519_wrong_message_refused() {
        let key = Ed25519Key::generate().unwrap();
        let sig = key.sign(b"message");
        assert_eq!(
            verify_ed25519(&key.public_bytes(), b"messagf", &sig),
            Err(CryptoError::BadSignature)
        );
        let other = Ed25519Key::generate().unwrap();
        assert_eq!(
            verify_ed25519(&other.public_bytes(), b"message", &sig),
            Err(CryptoError::BadSignature)
        );
    }
}
