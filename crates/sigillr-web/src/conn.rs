//! What the listener knows about a connection, given to every request on it as an extension.

use std::net::SocketAddr;

use sigillr_pki::PresentedChain;

/// Which host a connection was opened for, chosen by SNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRole {
    /// `SIGILLR_PUBLIC_ORIGIN`: no client certificate is requested.
    Public,
    /// `SIGILLR_CERT_ORIGIN`: a client certificate is requested (optional at the TLS layer).
    Cert,
    /// Single-host development mode (`SIGILLR_CERT_ORIGIN` unset): a certificate is requested on
    /// every connection and one router serves everything.
    Both,
}

impl HostRole {
    /// True when this connection asked the client for a certificate.
    pub fn requests_certificate(self) -> bool {
        matches!(self, HostRole::Cert | HostRole::Both)
    }
}

/// One TLS connection, as the handlers see it.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    /// The host the connection was opened for.
    pub role: HostRole,
    /// The host name requests on this connection must name (`Host` or `:authority`).
    /// `None` in single-host mode, where any host is served.
    pub host: Option<String>,
    /// The client's address.
    pub peer: SocketAddr,
    /// The client's certificate chain, leaf first, from `peer_certificates()`.
    /// `None` when the client sent none.
    pub chain: Option<PresentedChain>,
}
