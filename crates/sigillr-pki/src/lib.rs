//! sigillr-pki: certificates as sigillr sees them.
//!
//! Parse and classify client certificates ([`cert`]), the short fingerprint for pages
//! ([`fingerprint`]), accepted issuers ([`trust`]), and the crypto facade ([`crypto`], the only
//! module that names the crypto backend) with the rustls provider it installs ([`provider`]), and
//! sealing secrets at rest ([`seal`]).

pub mod cert;
pub mod crypto;
pub mod fingerprint;
pub mod provider;
pub mod revocation;
pub mod seal;
pub mod trust;

pub use cert::{
    CertError, CertKind, ClientCert, KeyAlg, PresentedChain, is_x509_v3, parse_client_cert,
    subject_dn,
};
pub use crypto::{CryptoError, PrivateKey, PublicKey, SignatureAlg};
pub use seal::{LocalSealer, SealError, SealPurpose, Sealed, Sealer, SealerKind};
pub use trust::{TrustAnchors, TrustError, VerifiedIssuer};
