//! PostgreSQL for tests: one fresh database per test, dropped when the [`TestDb`] is dropped.
//!
//! The server is the one `SIGILLR_TEST_DATABASE_URL` names (CI's `integration` job, or a local
//! server), or else a `postgres:17-alpine` container, pinned by digest (B-039), started once and
//! shared between the test databases alive at the same time; the last one to drop removes it.
//! Tests that use it are `#[ignore = "needs PostgreSQL: make test-pg"]`.
//!
//! The container is driven with the `docker` CLI rather than `testcontainers`: testcontainers
//! 0.28 needs `astral-tokio-tar`, which is unmaintained (RUSTSEC-2026-0440) and fails
//! `cargo deny` (B-024).
//!
//! Setup and teardown run on a plain thread of their own, so a [`TestDb`] can be made and dropped
//! from synchronous tests and from inside any tokio runtime alike.

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use sqlx::Connection;
use sqlx::postgres::PgConnection;

/// The variable naming an existing server, as a URL to its maintenance database.
pub const DATABASE_URL_ENV: &str = "SIGILLR_TEST_DATABASE_URL";

/// The image the container runs: `postgres:17-alpine`, pinned by its index digest (B-039).
pub const IMAGE: &str =
    "postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";

/// The superuser password of the container's server.
const PASSWORD: &str = "postgres";

/// How long a fresh container may take to accept connections (a first run pulls the image).
const READY_WITHIN: Duration = Duration::from_secs(180);

/// A container we started; removed, with its volumes, on drop.
struct Container {
    id: String,
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// A running server: the URL of its maintenance database, and the container if we started one.
struct Server {
    admin_url: String,
    _container: Option<Container>,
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

    /// Every row of every table of this database whose text form contains `needle`, as text or
    /// as the hex of its UTF-8 bytes (so inside a `bytea` too), case ignored, as `<table>: <row>`
    /// lines (FTR-012 R-3). Every schema but the system ones is searched.
    pub fn rows_containing(&self, needle: &str) -> Vec<String> {
        let url = self.url.clone();
        let needle = needle.to_owned();
        on_own_thread(move || {
            block_on(async {
                let mut conn = PgConnection::connect(&url)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the test database: {e}"));
                let tables: Vec<(String, String)> = sqlx::query_as(
                    "SELECT table_schema::text, table_name::text FROM information_schema.tables \
                     WHERE table_type = 'BASE TABLE' \
                     AND table_schema NOT IN ('pg_catalog', 'information_schema') \
                     ORDER BY 1, 2",
                )
                .fetch_all(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("cannot list the tables: {e}"));
                let mut out = Vec::new();
                for (schema, table) in tables {
                    let name = format!(
                        "\"{}\".\"{}\"",
                        schema.replace('"', "\"\""),
                        table.replace('"', "\"\"")
                    );
                    let sql = format!(
                        "SELECT t::text FROM {name} t WHERE t::text ILIKE '%' || $1 || '%' \
                         OR t::text ILIKE '%' || encode(convert_to($1, 'UTF8'), 'hex') || '%'"
                    );
                    let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                        .bind(&needle)
                        .fetch_all(&mut conn)
                        .await
                        .unwrap_or_else(|e| panic!("cannot search {name}: {e}"));
                    out.extend(rows.into_iter().map(|r| format!("{schema}.{table}: {r}")));
                }
                conn.close().await.ok();
                out
            })
        })
    }

    /// Runs `sql` against this database (a test breaks a table to see how the code under test
    /// fails). Panics with the reason if it does not run.
    pub fn run_sql(&self, sql: &str) {
        let url = self.url.clone();
        let sql = sql.to_owned();
        on_own_thread(move || {
            block_on(async {
                let mut conn = PgConnection::connect(&url)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the test database: {e}"));
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&mut conn)
                    .await
                    .unwrap_or_else(|e| panic!("test SQL failed: {e}"));
                conn.close().await.ok();
            });
        });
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
    let pw = format!("POSTGRES_PASSWORD={PASSWORD}");
    let id = docker(&[
        "run",
        "-d",
        "--label",
        "sigillr-test=sigillr-testkit",
        "-p",
        "127.0.0.1::5432",
        "-e",
        &pw,
        IMAGE,
    ]);
    let container = Container { id };
    let port = docker(&["port", &container.id, "5432/tcp"]);
    let port = port
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .unwrap_or_else(|| panic!("docker port gave no port for 5432: {port:?}"))
        .to_owned();
    let admin_url = format!("postgres://postgres:{PASSWORD}@127.0.0.1:{port}/postgres");
    wait_ready(&admin_url);
    Server {
        admin_url,
        _container: Some(container),
    }
}

/// Runs `docker <args>`, panics unless it exits 0, and returns its trimmed stdout.
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "no {DATABASE_URL_ENV} and cannot run docker (the PostgreSQL tests need one): {e}"
            )
        });
    assert!(
        out.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Waits until the server answers a query over TCP. The image's initdb phase listens on its
/// socket only, so a TCP answer means the real server is up.
fn wait_ready(admin_url: &str) {
    let deadline = Instant::now() + READY_WITHIN;
    block_on(async {
        loop {
            match PgConnection::connect(admin_url).await {
                Ok(mut conn) => {
                    if sqlx::raw_sql("SELECT 1").execute(&mut conn).await.is_ok() {
                        conn.close().await.ok();
                        return;
                    }
                }
                Err(e) if Instant::now() >= deadline => {
                    panic!("the test PostgreSQL did not accept connections in time: {e}")
                }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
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
