//! PostgreSQL for tests: one fresh database per test, dropped when the [`TestDb`] is dropped.
//!
//! The server is the one `SIGILLR_TEST_DATABASE_URL` names (CI's `integration` job, or a local
//! server), or else a `postgres:17-alpine` container, pinned by digest, that testcontainers starts
//! once and shares between the test databases alive at the same time; the last one to drop stops
//! it. Tests that use it are `#[ignore = "needs PostgreSQL: make test-pg"]`.
//!
//! Setup and teardown run on a plain thread of their own, so a [`TestDb`] can be made and dropped
//! from synchronous tests and from inside any tokio runtime alike.

use std::sync::{Arc, Mutex, Weak};

use sqlx::Connection;
use sqlx::postgres::PgConnection;
use testcontainers::core::{ContainerPort, ImageExt, WaitFor};
use testcontainers::runners::SyncRunner;
use testcontainers::{Container, GenericImage};

/// The variable naming an existing server, as a URL to its maintenance database.
pub const DATABASE_URL_ENV: &str = "SIGILLR_TEST_DATABASE_URL";

/// The image the container runs.
pub const POSTGRES_IMAGE: &str = "postgres";

/// The image tag the container runs: `postgres:17-alpine`, pinned by its index digest (B-039).
pub const POSTGRES_TAG: &str =
    "17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";

/// A running server: the URL of its maintenance database, and the container if we started one.
struct Server {
    admin_url: String,
    _container: Option<Container<GenericImage>>,
}

/// The server shared by the test databases alive now; empty when none is.
static SERVER: Mutex<Weak<Server>> = Mutex::new(Weak::new());

/// One database of its own for one test, on the shared test server.
pub struct TestDb {
    url: String,
    name: String,
    server: Option<Arc<Server>>,
}

impl TestDb {
    /// Creates a fresh, empty database. Panics with the reason when no server can be reached
    /// or started (no `SIGILLR_TEST_DATABASE_URL` and no container runtime).
    pub fn new() -> TestDb {
        on_own_thread(|| {
            let server = shared_server();
            let name = format!("sigillr_test_{}", hex(&crate::random_32()[..8]));
            block_on(async {
                let mut conn = PgConnection::connect(&server.admin_url)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the test PostgreSQL: {e}"));
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
                    .execute(&mut conn)
                    .await
                    .unwrap_or_else(|e| panic!("cannot create test database {name}: {e}"));
                conn.close().await.ok();
            });
            TestDb {
                url: with_database(&server.admin_url, &name),
                name,
                server: Some(server),
            }
        })
    }

    /// The URL of this test's database (it carries the server's credentials).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The name of this test's database.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Default for TestDb {
    fn default() -> Self {
        TestDb::new()
    }
}

impl Drop for TestDb {
    /// Drops the database (closing any connection still open to it), then lets go of the
    /// server, which stops the container if this was the last database on it.
    fn drop(&mut self) {
        let Some(server) = self.server.take() else {
            return;
        };
        let name = std::mem::take(&mut self.name);
        let result = std::thread::spawn(move || {
            block_on(async {
                if let Ok(mut conn) = PgConnection::connect(&server.admin_url).await {
                    let sql = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
                    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                        .execute(&mut conn)
                        .await;
                    conn.close().await.ok();
                }
            });
            drop(server);
        })
        .join();
        if result.is_err() && !std::thread::panicking() {
            panic!("dropping the test database panicked");
        }
    }
}

/// The server alive now, or a new one: the env URL's, or a fresh container.
fn shared_server() -> Arc<Server> {
    let mut slot = SERVER.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(server) = slot.upgrade() {
        return server;
    }
    let server = Arc::new(start_server());
    *slot = Arc::downgrade(&server);
    server
}

fn start_server() -> Server {
    if let Ok(url) = std::env::var(DATABASE_URL_ENV)
        && !url.trim().is_empty()
    {
        return Server {
            admin_url: url.trim().to_string(),
            _container: None,
        };
    }
    // The official image restarts once after initdb, so wait for the second "ready" line.
    let container = GenericImage::new(POSTGRES_IMAGE, POSTGRES_TAG)
        .with_exposed_port(ContainerPort::Tcp(5432))
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_PASSWORD", "postgres")
        .with_env_var("POSTGRES_HOST_AUTH_METHOD", "scram-sha-256")
        .with_env_var("POSTGRES_INITDB_ARGS", "--auth-host=scram-sha-256")
        .start()
        .unwrap_or_else(|e| {
            panic!("no {DATABASE_URL_ENV} and cannot start postgres:{POSTGRES_TAG}: {e}")
        });
    let host = container.get_host().expect("container host");
    let port = container
        .get_host_port_ipv4(5432)
        .expect("container port 5432 is mapped");
    Server {
        admin_url: format!("postgres://postgres:postgres@{host}:{port}/postgres"),
        _container: Some(container),
    }
}

/// Runs `f` on a new plain thread (outside any tokio runtime) and returns its result,
/// re-raising its panic.
fn on_own_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(f)
        .join()
        .unwrap_or_else(|p| std::panic::resume_unwind(p))
}

/// Runs a future to completion on a fresh single-threaded runtime.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime")
        .block_on(f)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `url` with its database path replaced by `name`; the query string, if any, is kept.
pub fn with_database(url: &str, name: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (url, None),
    };
    let after_scheme = base.find("://").map_or(0, |i| i + 3);
    let authority_end = base[after_scheme..]
        .find('/')
        .map_or(base.len(), |i| after_scheme + i);
    let mut out = format!("{}/{name}", &base[..authority_end]);
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::with_database;

    #[test]
    fn with_database_replaces_the_path() {
        assert_eq!(
            with_database("postgres://u:p@h:5432/postgres", "t1"),
            "postgres://u:p@h:5432/t1"
        );
        assert_eq!(
            with_database("postgres://u:p@h:5432/postgres?sslmode=disable", "t1"),
            "postgres://u:p@h:5432/t1?sslmode=disable"
        );
        assert_eq!(with_database("postgres://h", "t1"), "postgres://h/t1");
    }
}
