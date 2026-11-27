//! sigillr-oidc: the OpenID Connect provider's public face (ADR-0003).
//!
//! Compact JWS signing and verification, ES256 and RS256 only ([`jws`]), and public JSON Web
//! Keys with their RFC 7638 thumbprints ([`jwks`]), the provider's signing keys with their
//! rotation ([`keys`]), the discovery document ([`discovery`]) and the routes that serve it and
//! the JWKS ([`routes`]). Every signature goes through `sigillr-pki::crypto`; this crate names no
//! crypto backend.

use std::sync::Arc;

use sigillr_account::AccountDeps;
use url::Url;

pub mod discovery;
pub mod jwks;
pub mod jws;
pub mod keys;
pub mod routes;

pub use discovery::Discovery;
pub use jwks::{Jwk, JwkError, JwkParams, JwkSet};
pub use jws::{Alg, Header, JwsError, sign_compact, verify_compact};
pub use keys::{KeyError, KeyPolicy, ROTATION_LOCK, RotationReport, SigningKeys, rotation_job};
pub use routes::{cert_host_routes, public_routes};

/// What the provider is configured with.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// The issuer: the public origin (`SIGILLR_PUBLIC_ORIGIN`).
    pub issuer: Url,
    /// The certificate host's origin (`SIGILLR_CERT_ORIGIN`), where the authorisation endpoint
    /// and the mTLS endpoint aliases live; in single-host mode, the issuer.
    pub cert_origin: Url,
}

impl OidcConfig {
    /// The issuer as it appears in tokens and discovery: the origin with no trailing slash.
    pub fn issuer_text(&self) -> String {
        self.issuer.origin().ascii_serialization()
    }

    /// `path` on the issuer's (public) host.
    pub fn public_url(&self, path: &str) -> String {
        format!("{}{path}", self.issuer_text())
    }

    /// `path` on the certificate host.
    pub fn cert_url(&self, path: &str) -> String {
        format!("{}{path}", self.cert_origin.origin().ascii_serialization())
    }
}

/// The provider: its configuration, its signing keys and the account dependencies. The flow
/// items add their handles.
pub struct Provider {
    /// The configuration.
    pub cfg: Arc<OidcConfig>,
    /// The signing keys.
    pub keys: Arc<SigningKeys>,
    /// The private store, index, clock and audit sink.
    pub account: Arc<AccountDeps>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("cfg", &self.cfg)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}
