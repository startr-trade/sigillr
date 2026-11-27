//! Client authentication at the token endpoint and the binding it gives the access token
//! (RFC 8705, RFC 9449).

/// What an access token is bound to (its `cnf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// The client's TLS certificate: `cnf.x5t#S256`, SHA-256 of its DER.
    Certificate {
        /// SHA-256 of the certificate's DER.
        x5t_s256: [u8; 32],
    },
    /// A DPoP key: `cnf.jkt`, its RFC 7638 thumbprint.
    Dpop {
        /// The key's thumbprint, base64url.
        jkt: String,
    },
}
