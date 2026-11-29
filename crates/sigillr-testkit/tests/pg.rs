//! `TestDb`: one database per test, gone after `Drop` (FEAT-012 T1); `TlsTestDb`: a database on
//! a server that speaks only TLS (MNT-004).

use secrecy::SecretString;
use sigillr_pg::{DbTls, PoolOptions, SearchPath};
use sigillr_testkit::pg::{TestDb, TlsTestDb};

async fn exists(conn: &tokio_postgres::Client, name: &str) -> bool {
    conn.query_one(
        "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)",
        &[&name],
    )
    .await
    .expect("query pg_database")
    .get(0)
}

#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn test_db_gives_each_test_its_own_database() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        // Made and dropped inside a runtime, as the async PostgreSQL tests do.
        let watcher = TestDb::new();
        let a = TestDb::new();
        let b = TestDb::new();
        assert_ne!(a.name(), b.name());

        let ca = a.client().await;
        ca.batch_execute("CREATE TABLE only_in_a (x int)")
            .await
            .expect("create table in a");
        let cb = b.client().await;
        let seen: Option<String> = cb
            .query_one("SELECT to_regclass('only_in_a')::text", &[])
            .await
            .expect("query b")
            .get(0);
        assert_eq!(seen, None, "b must not see a's table");

        let cw = watcher.client().await;
        let a_name = a.name().to_string();
        assert!(exists(&cw, &a_name).await);
        // a's connection is still open: Drop forces it closed.
        drop(a);
        assert!(!exists(&cw, &a_name).await, "a's database is dropped");
        drop(ca);
        drop(cb);
        drop(cw);
    });
}

/// The TLS harness refuses plaintext: a `DbTls::Off` connection is refused by `pg_hba.conf`,
/// which has no `host` line, while a verified one is served.
#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn tls_harness_serves_only_tls() {
    let db = TlsTestDb::new();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let opts = || PoolOptions {
            name: "test",
            max_size: 1,
            search_path: SearchPath::Startup("pg_catalog"),
        };
        let url = SecretString::from(db.url().to_owned());

        let plain = sigillr_pg::pool(&url, &DbTls::Off, opts()).expect("a pool");
        let err = sigillr_pg::first_connection(&plain)
            .await
            .err()
            .expect("plaintext must be refused");
        assert_eq!(
            err.code(),
            Some("28000"),
            "refused by pg_hba (no plaintext line): {err}"
        );

        let tls = sigillr_pg::pool(&url, &db.tls(), opts()).expect("a pool");
        let conn = sigillr_pg::first_connection(&tls)
            .await
            .expect("verified TLS is served");
        let ssl: bool = conn
            .query_one(
                "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .await
            .expect("pg_stat_ssl")
            .get(0);
        assert!(ssl, "the session is encrypted");
    });
}
