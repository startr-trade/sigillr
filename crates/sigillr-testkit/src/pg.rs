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
//!
//! Ordinary suites stay plaintext ([`TestDb::tls`] is [`DbTls::Off`]). [`TlsTestDb`] is a
//! database on a TLS-only server (MNT-004): a container of the same pinned image with per-run
//! certificates made by the host `openssl` CLI, and a `pg_hba.conf` with no plaintext TCP line.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use secrecy::SecretString;
use sigillr_pg::{DbTls, PoolOptions, SearchPath};
use tokio_postgres::NoTls;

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
                let conn = plain_connect(&server.admin_url)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the test PostgreSQL: {e}"));
                conn.batch_execute(&format!("CREATE DATABASE \"{name}\""))
                    .await
                    .unwrap_or_else(|e| panic!("cannot create test database {name}: {e}"));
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

    /// The TLS setting for this database: the shared test server is plaintext.
    pub fn tls(&self) -> DbTls {
        DbTls::Off
    }

    /// A plaintext client on this test's database, its connection task spawned on the caller's
    /// runtime (tests use it for direct SQL).
    pub async fn client(&self) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(&self.url, NoTls)
            .await
            .unwrap_or_else(|e| panic!("cannot reach the test database: {e}"));
        tokio::spawn(connection);
        client
    }

    /// Every row of every table of this database whose text form contains `needle`, as text or
    /// as the hex of its UTF-8 bytes (so inside a `bytea` too), case ignored, as `<table>: <row>`
    /// lines (FTR-012 R-3). Every schema but the system ones is searched.
    pub fn rows_containing(&self, needle: &str) -> Vec<String> {
        let url = self.url.clone();
        let needle = needle.to_owned();
        on_own_thread(move || {
            block_on(async {
                let conn = plain_connect(&url)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the test database: {e}"));
                let tables = conn
                    .query(
                        "SELECT table_schema::text, table_name::text FROM information_schema.tables \
                         WHERE table_type = 'BASE TABLE' \
                         AND table_schema NOT IN ('pg_catalog', 'information_schema') \
                         ORDER BY 1, 2",
                        &[],
                    )
                    .await
                    .unwrap_or_else(|e| panic!("cannot list the tables: {e}"));
                let mut out = Vec::new();
                for row in tables {
                    let schema: String = row.get(0);
                    let table: String = row.get(1);
                    let name = format!(
                        "\"{}\".\"{}\"",
                        schema.replace('"', "\"\""),
                        table.replace('"', "\"\"")
                    );
                    let sql = format!(
                        "SELECT t::text FROM {name} t WHERE t::text ILIKE '%' || $1::text || '%' \
                         OR t::text ILIKE '%' || encode(convert_to($1::text, 'UTF8'), 'hex') || '%'"
                    );
                    let rows = conn
                        .query(sql.as_str(), &[&needle])
                        .await
                        .unwrap_or_else(|e| panic!("cannot search {name}: {e}"));
                    out.extend(
                        rows.iter()
                            .map(|r| format!("{schema}.{table}: {}", r.get::<_, String>(0))),
                    );
                }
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
                let conn = plain_connect(&url)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the test database: {e}"));
                conn.batch_execute(&sql)
                    .await
                    .unwrap_or_else(|e| panic!("test SQL failed: {e}"));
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
                if let Ok(conn) = plain_connect(&server.admin_url).await {
                    let sql = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
                    let _ = conn.batch_execute(&sql).await;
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

/// A TLS-only server with per-run certificates; removed (container and certificates) on drop.
struct TlsServer {
    port: String,
    /// Holds `ca.crt`, `other-ca.crt` and the server's key and certificate for this run.
    dir: tempfile::TempDir,
    _container: Container,
}

impl TlsServer {
    fn admin_url(&self) -> String {
        format!(
            "postgres://postgres:{PASSWORD}@127.0.0.1:{}/postgres",
            self.port
        )
    }

    fn ca_file(&self) -> PathBuf {
        self.dir.path().join("ca.crt")
    }
}

/// The TLS server shared by the TLS test databases alive now; empty when none is.
static TLS_SERVER: Mutex<Weak<TlsServer>> = Mutex::new(Weak::new());

/// One database of its own for one test, on a server that speaks only TLS (MNT-004).
pub struct TlsTestDb {
    name: String,
    url: String,
    server: Option<Arc<TlsServer>>,
}

impl TlsTestDb {
    /// Creates a fresh database on the shared TLS-only server, starting the server if none is up.
    /// Panics with the reason when docker or the `openssl` CLI is missing.
    pub fn new() -> TlsTestDb {
        on_own_thread(|| {
            let server = shared_tls_server();
            let name = format!("sigillr_tls_test_{}", hex(&crate::random_32()[..8]));
            let admin = server.admin_url();
            let tls = DbTls::VerifyFull {
                ca_file: server.ca_file(),
            };
            block_on(async {
                let conn = tls_connect(&admin, &tls)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the TLS test PostgreSQL: {e}"));
                conn.batch_execute(&format!("CREATE DATABASE \"{name}\""))
                    .await
                    .unwrap_or_else(|e| panic!("cannot create test database {name}: {e}"));
            });
            TlsTestDb {
                url: with_database(&admin, &name),
                name,
                server: Some(server),
            }
        })
    }

    fn server(&self) -> &TlsServer {
        self.server
            .as_deref()
            .expect("the server is held until drop")
    }

    /// The URL of this test's database, with host `127.0.0.1` (the name its certificate carries).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The name of this test's database.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The same server and database under a name its certificate does not carry: `hostaddr`
    /// connects to 127.0.0.1, while TLS verifies `wrong-name.sigillr.test`.
    pub fn url_with_wrong_name(&self) -> String {
        format!(
            "postgres://postgres:{PASSWORD}@wrong-name.sigillr.test:{}/{}?hostaddr=127.0.0.1",
            self.server().port,
            self.name
        )
    }

    /// Verified TLS against the CA that signed the server's certificate.
    pub fn tls(&self) -> DbTls {
        DbTls::VerifyFull {
            ca_file: self.server().ca_file(),
        }
    }

    /// Verified TLS against a second CA that signed nothing here.
    pub fn untrusted_tls(&self) -> DbTls {
        DbTls::VerifyFull {
            ca_file: self.server().dir.path().join("other-ca.crt"),
        }
    }

    /// `(client backends of this database using TLS, all client backends of this database)`,
    /// read over an admin TLS connection, which is not counted.
    pub fn ssl_backends(&self) -> (i64, i64) {
        let admin = self.server().admin_url();
        let tls = self.tls();
        let name = self.name.clone();
        on_own_thread(move || {
            block_on(async {
                let conn = tls_connect(&admin, &tls)
                    .await
                    .unwrap_or_else(|e| panic!("cannot reach the TLS test PostgreSQL: {e}"));
                let row = conn
                    .query_one(
                        "SELECT count(*) FILTER (WHERE s.ssl), count(*) \
                         FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) \
                         WHERE a.datname = $1 AND a.backend_type = 'client backend' \
                         AND a.pid <> pg_backend_pid()",
                        &[&name],
                    )
                    .await
                    .unwrap_or_else(|e| panic!("cannot read pg_stat_ssl: {e}"));
                (row.get::<_, i64>(0), row.get::<_, i64>(1))
            })
        })
    }
}

impl Default for TlsTestDb {
    fn default() -> Self {
        TlsTestDb::new()
    }
}

impl Drop for TlsTestDb {
    /// Drops the database, then lets go of the server, which removes the container and the
    /// certificates if this was the last TLS database on it.
    fn drop(&mut self) {
        let Some(server) = self.server.take() else {
            return;
        };
        let name = std::mem::take(&mut self.name);
        let result = std::thread::spawn(move || {
            let admin = server.admin_url();
            let tls = DbTls::VerifyFull {
                ca_file: server.ca_file(),
            };
            block_on(async {
                if let Ok(conn) = tls_connect(&admin, &tls).await {
                    let sql = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
                    let _ = conn.batch_execute(&sql).await;
                }
            });
            drop(server);
        })
        .join();
        if result.is_err() && !std::thread::panicking() {
            panic!("dropping the TLS test database panicked");
        }
    }
}

/// One verified-TLS connection through `sigillr_pg`, detached from its one-connection pool.
async fn tls_connect(url: &str, tls: &DbTls) -> Result<sigillr_pg::Object, sigillr_pg::DbError> {
    let pool = sigillr_pg::pool(
        &SecretString::from(url.to_owned()),
        tls,
        PoolOptions {
            name: "test",
            max_size: 1,
            search_path: SearchPath::Startup("pg_catalog"),
        },
    )
    .unwrap_or_else(|e| panic!("the TLS test pool is refused: {e}"));
    sigillr_pg::first_connection(&pool).await
}

fn shared_tls_server() -> Arc<TlsServer> {
    let mut slot = TLS_SERVER.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(server) = slot.upgrade() {
        return server;
    }
    let server = Arc::new(start_tls_server());
    *slot = Arc::downgrade(&server);
    server
}

/// Runs `openssl <args>` in `dir`, panicking unless it exits 0.
fn openssl(dir: &std::path::Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("the TLS PostgreSQL tests need the openssl CLI: {e}"));
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A CA certificate and key, P-256, valid for two days.
fn make_ca(dir: &std::path::Path, name: &str) {
    let key = format!("{name}.key");
    let crt = format!("{name}.crt");
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &crt,
            "-days",
            "2",
            "-subj",
            "/CN=sigillr-test-db-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
}

/// The per-run certificates and `pg_hba.conf` in a fresh temporary directory.
fn make_tls_files() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let d = dir.path();
    make_ca(d, "ca");
    make_ca(d, "other-ca");
    openssl(
        d,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/CN=127.0.0.1",
        ],
    );
    std::fs::write(
        d.join("ext.cnf"),
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n",
    )
    .expect("write ext.cnf");
    openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-out",
            "server.crt",
            "-extfile",
            "ext.cnf",
        ],
    );
    // No `host` line: plaintext TCP is refused by the server too.
    std::fs::write(
        d.join("pg_hba.conf"),
        "local all all trust\nhostssl all all all scram-sha-256\n",
    )
    .expect("write pg_hba.conf");
    // `docker cp` keeps this directory's mode as `/tls-in`'s; the server (user postgres) must be
    // able to read `pg_hba.conf` there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))
            .expect("chmod the run directory");
        std::fs::set_permissions(
            d.join("pg_hba.conf"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod pg_hba.conf");
    }
    dir
}

/// The wrapper the container runs: PostgreSQL refuses a key it does not own, so the key and
/// certificate are installed for user postgres before the image's entrypoint starts it.
const TLS_WRAPPER: &str = "install -o postgres -g postgres -m 0600 /tls-in/server.key \
    /var/lib/postgresql/server.key && install -o postgres -g postgres -m 0644 \
    /tls-in/server.crt /var/lib/postgresql/server.crt && exec docker-entrypoint.sh postgres \
    -c ssl=on -c ssl_cert_file=/var/lib/postgresql/server.crt \
    -c ssl_key_file=/var/lib/postgresql/server.key -c hba_file=/tls-in/pg_hba.conf";

fn start_tls_server() -> TlsServer {
    let dir = make_tls_files();
    let pw = format!("POSTGRES_PASSWORD={PASSWORD}");
    let id = docker(&[
        "create",
        "--label",
        "sigillr-test=sigillr-testkit",
        "--entrypoint",
        "sh",
        "-p",
        "127.0.0.1::5432",
        "-e",
        &pw,
        IMAGE,
        "-c",
        TLS_WRAPPER,
    ]);
    let container = Container { id };
    // `docker cp` works with a remote daemon, where a bind mount may not.
    let src = format!("{}/.", dir.path().display());
    docker(&["cp", &src, &format!("{}:/tls-in", container.id)]);
    docker(&["start", &container.id]);
    let port = docker(&["port", &container.id, "5432/tcp"]);
    let port = port
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .unwrap_or_else(|| panic!("docker port gave no port for 5432: {port:?}"))
        .to_owned();
    let server = TlsServer {
        port,
        dir,
        _container: container,
    };
    wait_tls_ready(&server);
    server
}

/// Waits until a verified-TLS connection answers `SELECT 1`.
fn wait_tls_ready(server: &TlsServer) {
    let admin = server.admin_url();
    let tls = DbTls::VerifyFull {
        ca_file: server.ca_file(),
    };
    let deadline = Instant::now() + READY_WITHIN;
    block_on(async {
        loop {
            match tls_connect(&admin, &tls).await {
                Ok(conn) => {
                    if conn.batch_execute("SELECT 1").await.is_ok() {
                        return;
                    }
                }
                Err(e) if Instant::now() >= deadline => {
                    panic!("the TLS test PostgreSQL did not accept connections in time: {e}")
                }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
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
            match plain_connect(admin_url).await {
                Ok(conn) => {
                    if conn.batch_execute("SELECT 1").await.is_ok() {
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

/// A plaintext connection, its connection task spawned on the current runtime (the harness's
/// own thread runtime).
async fn plain_connect(url: &str) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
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
