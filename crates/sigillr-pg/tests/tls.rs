//! `sigillr-pg` against PostgreSQL servers (MNT-004 R-1, R-2).

use secrecy::SecretString;
use sigillr_pg::{DbTls, PoolOptions, SearchPath};
use sigillr_testkit::pg::{TestDb, TlsTestDb};

fn opts() -> PoolOptions {
    PoolOptions {
        name: "index",
        max_size: 2,
        search_path: SearchPath::AfterConnect("SET search_path = sigillr_index, pg_catalog"),
    }
}

fn secret(url: &str) -> SecretString {
    SecretString::from(url.to_owned())
}

/// `pool()` makes no connection: against a port that refuses, it still returns a pool.
#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn pool_is_lazy() {
    let url = secret("postgres://sigillr:pw@127.0.0.1:1/sigillr");
    let pool =
        sigillr_pg::pool(&url, &DbTls::Off, opts()).expect("a pool, with no connection made");
    let status = pool.status();
    assert_eq!(status.size, 0, "no connection was opened");
    assert_eq!(status.max_size, 2);
}

/// A verify-full pool to the TLS server connects, runs the post-create hook, and its session is
/// encrypted.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pool_connects_with_verify_full() {
    let db = TlsTestDb::new();
    let pool = sigillr_pg::pool(&secret(db.url()), &db.tls(), opts()).expect("a pool");
    let conn = sigillr_pg::first_connection(&pool)
        .await
        .expect("a verified connection");
    let row = conn
        .query_one(
            "SELECT s.ssl, current_setting('search_path') FROM pg_stat_ssl s \
             WHERE s.pid = pg_backend_pid()",
            &[],
        )
        .await
        .expect("pg_stat_ssl");
    assert!(row.get::<_, bool>(0), "the session is encrypted");
    assert_eq!(row.get::<_, String>(1), "sigillr_index, pg_catalog");
}

/// A plaintext server answers `N` to SSLRequest: the connection fails, is classified as a TLS
/// refusal, and carries tokio-postgres's text (pinned here against the locked version).
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn plaintext_server_refuses_tls_and_is_classified() {
    let tls_db = TlsTestDb::new();
    let plain = TestDb::new();
    let pool = sigillr_pg::pool(&secret(plain.url()), &tls_db.tls(), opts()).expect("a pool");
    let err = sigillr_pg::first_connection(&pool)
        .await
        .err()
        .expect("a plaintext server must be refused");
    assert!(err.is_tls_refusal(), "classified as a TLS refusal: {err}");
    assert!(
        err.to_string().contains("server does not support TLS"),
        "the pinned text: {err}"
    );
    assert_eq!(
        err.code(),
        None,
        "no server error: the server never got that far"
    );
}
