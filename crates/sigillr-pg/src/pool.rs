//! `pool()`: a lazy deadpool over tokio-postgres, with verified TLS or none.

use std::time::Duration;

use deadpool_postgres::{
    Hook, HookError, Manager, ManagerConfig, Object, Pool, RecyclingMethod, Runtime,
};
use secrecy::SecretString;

use crate::error::{DbConfigError, DbError};
use crate::tls::{DbTls, client_config};
use crate::url::config;

/// Waiting for a pooled connection (sqlx's acquire timeout).
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Creating one connection: TCP, TLS and SCRAM.
const CREATE_TIMEOUT: Duration = Duration::from_secs(10);
/// The recycle check (`RecyclingMethod::Verified`).
const RECYCLE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct PoolOptions {
    /// What the log line and errors call this database: "index" or "private store".
    pub name: &'static str,
    pub max_size: usize,
    /// `Startup("sigillr_private,pg_catalog")` sends `options=-c search_path=…` (the private
    /// store); `AfterConnect("SET search_path = sigillr_index, pg_catalog")` runs it in
    /// `post_create` (the index).
    pub search_path: SearchPath,
}

pub enum SearchPath {
    Startup(&'static str),
    AfterConnect(&'static str),
}

/// A pool for `url` under `tls`. Makes no connection. Logs once: at info,
/// `database connection mode` with fields `database`, `tls` ("verify-full") and `ca_file`; with
/// TLS off, at warning, `database connection mode: not encrypted (TLS off)` with `database` and
/// `tls`. Errors never contain the URL.
pub fn pool(url: &SecretString, tls: &DbTls, opts: PoolOptions) -> Result<Pool, DbConfigError> {
    let mut pg = config(url, tls.kind())?;
    if let SearchPath::Startup(path) = opts.search_path {
        pg.options(format!("-c search_path={path}"));
    }
    let manager_config = ManagerConfig {
        recycling_method: RecyclingMethod::Verified,
    };
    let manager = match tls {
        DbTls::VerifyFull { ca_file } => {
            Manager::from_config(pg, client_config(ca_file)?, manager_config)
        }
        DbTls::Off => Manager::from_config(pg, tokio_postgres::NoTls, manager_config),
    };
    let mut builder = Pool::builder(manager)
        .max_size(opts.max_size.max(1))
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(WAIT_TIMEOUT))
        .create_timeout(Some(CREATE_TIMEOUT))
        .recycle_timeout(Some(RECYCLE_TIMEOUT));
    if let SearchPath::AfterConnect(sql) = opts.search_path {
        builder = builder.post_create(Hook::async_fn(move |client, _| {
            Box::pin(async move { client.batch_execute(sql).await.map_err(HookError::Backend) })
        }));
    }
    let pool = builder
        .build()
        .map_err(|e| DbConfigError::Tls(e.to_string()))?;
    match tls {
        DbTls::VerifyFull { ca_file } => tracing::info!(
            database = opts.name,
            tls = tls.mode(),
            ca_file = %ca_file.display(),
            "database connection mode"
        ),
        // Off is the operator's choice, but never a quiet one.
        DbTls::Off => tracing::warn!(
            database = opts.name,
            tls = tls.mode(),
            "database connection mode: not encrypted (TLS off)"
        ),
    }
    Ok(pool)
}

/// Takes one connection from `pool` and returns it: the eager connect of `Index::connect`,
/// `PrivateStore::connect` and the migrate job.
pub async fn first_connection(pool: &Pool) -> Result<Object, DbError> {
    pool.get().await.map_err(DbError::from)
}

/// A pool's state (MNT-008), read from atomics: never blocks, never connects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStatus {
    /// The most connections the pool opens.
    pub max_size: usize,
    /// Connections open now, in use or idle.
    pub size: usize,
    /// Open connections idle in the pool.
    pub available: usize,
    /// Callers waiting for a connection.
    pub waiting: usize,
}

/// The state of `pool` now (MNT-008).
pub fn status(pool: &Pool) -> PoolStatus {
    let s = pool.status();
    PoolStatus {
        max_size: s.max_size,
        size: s.size,
        available: s.available,
        waiting: s.waiting,
    }
}
