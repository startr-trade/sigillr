//! sigillr-web: registration site behind mTLS.
//!
//! Role as described in the architecture component doc `architecture/components/web.md` on the sigillr board.
//! The listener ([`tls`]) ends TLS on one port and splits the public host from the certificate
//! host by SNI; [`conn::ConnInfo`] carries each connection's role and client certificate to its
//! requests, and [`host_guard`] answers 421 to a request for the other host.

pub mod conn;
pub mod host_guard;
pub mod tls;

pub use conn::{ConnInfo, HostRole};
pub use tls::{CertHost, CertPaths, TlsError, TlsListener, TlsSettings};
