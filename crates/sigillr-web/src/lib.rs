//! sigillr-web: registration site behind mTLS.
//!
//! Role as described in the architecture component doc `architecture/components/web.md` on the sigillr board.
//! The listener ([`tls`]) ends TLS on one port and splits the public host from the certificate
//! host by SNI; [`conn::ConnInfo`] carries each connection's role and client certificate to its
//! requests, and [`host_guard`] answers 421 to a request for the other host. [`auth`] has the
//! certificate extractors and refusal pages, [`csrf`] the form tokens and request guards.

use std::sync::Arc;

use sigillr_account::LoginCheck;
use sigillr_model::Clock;

pub mod auth;
pub mod conn;
pub mod csrf;
pub mod host_guard;
pub mod tls;

pub use auth::{CertSession, refusal_response};
pub use conn::{ConnInfo, HostRole};
pub use csrf::CsrfKey;
pub use tls::{CertFiles, TlsError, TlsListener, TlsSettings, serve};

/// What every handler of the web app shares. T9 adds the remaining fields of the Design's
/// `AppState` (configuration, account dependencies, OIDC provider, audit, metrics) as the items
/// providing them land.
#[derive(Clone)]
pub struct AppState {
    /// The certificate login check.
    pub login: Arc<LoginCheck>,
    /// The form-token key.
    pub csrf: Arc<CsrfKey>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
}
