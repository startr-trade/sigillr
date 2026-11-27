//! sigillr-oidc: the OpenID Connect provider's public face (ADR-0003).
//!
//! Compact JWS signing and verification, ES256 and RS256 only ([`jws`]), and public JSON Web
//! Keys with their RFC 7638 thumbprints ([`jwks`]). Every signature goes through
//! `sigillr-pki::crypto`; this crate names no crypto backend.

pub mod jwks;
pub mod jws;

pub use jwks::{Jwk, JwkError, JwkParams, JwkSet};
pub use jws::{Alg, Header, JwsError, sign_compact, verify_compact};
