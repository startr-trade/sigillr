//! sigillr-pki: certificates as sigillr sees them.
//!
//! Parse and classify client certificates ([`cert`]), the short fingerprint for pages
//! ([`fingerprint`]), accepted issuers ([`trust`]), and the crypto facade ([`crypto`], the only
//! module that names the crypto backend) with the rustls provider it installs ([`provider`]), and
//! sealing secrets at rest ([`seal`], and [`seal_transit`] for a Transit KMS).

pub mod cert;
pub mod cpu;
pub mod crypto;
pub mod fingerprint;
pub mod provider;
pub mod public_roots;
pub mod revocation;
pub mod seal;
pub mod seal_transit;
pub mod trust;

pub use cert::{
    CertError, CertKind, ClientCert, KeyAlg, PresentedChain, is_x509_v3, parse_client_cert,
    subject_dn, tls_pin,
};
pub use crypto::{CryptoError, PrivateKey, PublicKey, SignatureAlg};
pub use public_roots::{PUBLIC_ROOTS_PEM, PUBLIC_ROOTS_SOURCE};
pub use seal::{LocalSealer, SealError, SealPurpose, Sealed, Sealer, SealerKind};
pub use seal_transit::{TRANSIT_SCHEME, TransitConfig, TransitConfigError, TransitSealer};
pub use trust::{AnchorOrigin, TrustAnchors, TrustError, VerifiedIssuer};
