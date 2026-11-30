//! `DbError` (a failed database call) and `DbConfigError` (a refused setting). Neither ever
//! carries the database URL.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::path::PathBuf;

/// Why a database call failed. Its Display is the server's or library's message, never a URL.
#[derive(Debug)]
pub struct DbError(Inner);

#[derive(Debug)]
enum Inner {
    Pg(tokio_postgres::Error),
    Pool(deadpool_postgres::PoolError),
}

impl DbError {
    fn inner(&self) -> &(dyn StdError + 'static) {
        match &self.0 {
            Inner::Pg(e) => e,
            Inner::Pool(e) => e,
        }
    }

    fn pg(&self) -> Option<&tokio_postgres::Error> {
        match &self.0 {
            Inner::Pg(e) => Some(e),
            Inner::Pool(_) => None,
        }
    }

    /// SQLSTATE, when the server answered with an error.
    pub fn code(&self) -> Option<&str> {
        self.pg().and_then(|e| e.code()).map(|c| c.code())
    }

    /// SQLSTATE 23505.
    pub fn is_unique_violation(&self) -> bool {
        self.code() == Some("23505")
    }

    /// SQLSTATE 23503.
    pub fn is_foreign_key_violation(&self) -> bool {
        self.code() == Some("23503")
    }

    /// The server's message when it answered.
    pub fn message(&self) -> Option<&str> {
        self.pg().and_then(|e| e.as_db_error()).map(|d| d.message())
    }

    /// True when TLS was refused: the certificate did not verify (a `rustls::Error` in the
    /// source chain), or the server does not offer TLS. Such a failure is not retried.
    pub fn is_tls_refusal(&self) -> bool {
        chain_is_tls_refusal(self.inner())
    }
}

/// tokio-postgres's own Display is only the kind ("db error", "error performing TLS
/// handshake"); the reason is in its source chain. This is the chain, joined with ": ", each
/// level once.
impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&chain_text(self.inner()))
    }
}

impl StdError for DbError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.inner())
    }
}

/// `e` and its sources as one line, skipping a level whose text the line already holds.
pub(crate) fn chain_text(e: &(dyn StdError + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(err) = cur {
        let text = err.to_string();
        if !text.is_empty() && !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        cur = err.source();
    }
    out
}

/// The text tokio-postgres raises, as a boxed string with no kind, when the server answers `N`
/// to SSLRequest. Pinned against the locked version by `plaintext_server_refuses_tls_and_is_classified`.
const NO_TLS_TEXT: &str = "server does not support TLS";

pub(crate) fn chain_is_tls_refusal(e: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(e);
    while let Some(err) = cur {
        if err.is::<rustls::Error>() {
            return true;
        }
        if let Some(io) = err.downcast_ref::<io::Error>()
            && io.get_ref().is_some_and(|i| i.is::<rustls::Error>())
        {
            return true;
        }
        if err.to_string().contains(NO_TLS_TEXT) {
            return true;
        }
        cur = err.source();
    }
    false
}

impl From<tokio_postgres::Error> for DbError {
    fn from(e: tokio_postgres::Error) -> Self {
        DbError(Inner::Pg(e))
    }
}

impl From<deadpool_postgres::PoolError> for DbError {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        use deadpool_postgres::{HookError, PoolError};
        match e {
            PoolError::Backend(e) | PoolError::PostCreateHook(HookError::Backend(e)) => {
                DbError(Inner::Pg(e))
            }
            other => DbError(Inner::Pool(other)),
        }
    }
}

/// A database setting that is refused before any connection is made.
#[derive(Debug, thiserror::Error)]
pub enum DbConfigError {
    #[error("not a postgres:// or postgresql:// URL")]
    Scheme,
    /// The parser's reason, never the URL.
    #[error("the URL does not parse: {0}")]
    Url(String),
    #[error(
        "the URL says sslmode={found}, but the TLS setting is {setting}; remove sslmode or set it to {expected}"
    )]
    SslModeConflict {
        found: String,
        setting: &'static str,
        expected: &'static str,
    },
    #[error("the URL sets {0}; the CA comes from the CA file setting and TLS from the TLS setting")]
    SslParameter(String),
    #[error("a Unix socket cannot carry TLS; use a host name, or set the TLS setting to off")]
    UnixSocketWithTls,
    /// A host that is a socket path, on a platform without Unix sockets (Windows).
    #[error("this platform has no Unix sockets; give a host name")]
    NoUnixSockets,
    #[error("CA file {path}: {reason}")]
    CaFile { path: PathBuf, reason: String },
    #[error("TLS setup: {0}")]
    Tls(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_refusal_classified() {
        let wrapped = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert!(
            chain_is_tls_refusal(&wrapped),
            "rustls::Error inside io::Error"
        );
        let direct = rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName);
        assert!(chain_is_tls_refusal(&direct), "rustls::Error itself");
        let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused");
        assert!(
            !chain_is_tls_refusal(&refused),
            "a refused TCP connect is not a TLS refusal"
        );
        let text: Box<dyn StdError + Send + Sync> = NO_TLS_TEXT.into();
        assert!(chain_is_tls_refusal(text.as_ref()), "a server without TLS");
    }
}
