//! The one copy of Sigillr's PostgreSQL connection rules (MNT-004), shared by the index and the
//! private store so the two cannot drift.
//!
//! A database is reached either with verified TLS ([`DbTls::VerifyFull`]: the server's certificate
//! must chain to the configured CA file and match the URL's host) or with none ([`DbTls::Off`]).
//! There is no third mode, no built-in roots and no unverified TLS. Errors never carry the URL.

mod error;
mod pool;
mod tls;
mod url;

pub use deadpool_postgres::{GenericClient, Object, Pool, PoolError, Transaction};
pub use tokio_postgres::{IsolationLevel, Row, types::ToSql};

pub use error::{DbConfigError, DbError};
pub use pool::{PoolOptions, PoolStatus, SearchPath, first_connection, pool, status};
pub use tls::{DbTls, DbTlsMode, load_ca};
pub use url::check_url;
