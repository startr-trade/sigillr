//! What the listener knows about a connection, given to every request on it as an extension.

use std::sync::Arc;

use sigillr_pki::PresentedChain;

/// Which host a connection was opened for, chosen by SNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRole {
    /// `SIGILLR_PUBLIC_ORIGIN`: no client certificate is requested.
    Public,
    /// `SIGILLR_CERT_ORIGIN`: a client certificate is requested (optional at the TLS layer).
    /// In single-host development mode (`SIGILLR_CERT_ORIGIN` unset) every connection is one.
    Certificate,
}

/// One TLS connection, as the handlers see it.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    /// The host the connection was opened for.
    pub role: HostRole,
    /// The server name the client sent in its ClientHello, if any.
    pub sni: Option<String>,
    /// The client's certificate chain, leaf first, from `peer_certificates()`.
    /// `None` when the client sent none.
    pub chain: Option<Arc<PresentedChain>>,
}
