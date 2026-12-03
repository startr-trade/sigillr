//! MNT-004: verified TLS to PostgreSQL, against a server that speaks only TLS (`TlsTestDb`).
//! R-1: the server, the migration job and an index command reach both databases with verified
//! TLS. R-2: an untrusted certificate, a wrong name or a server without TLS is refused at once,
//! never retried and never answered by a plaintext fallback.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use secrecy::SecretString;
use sigillr::config::Config;
use sigillr_index::{Index, IndexConfig, IndexError};
use sigillr_pg::DbTls;
use sigillr_private::{PrivateConfig, PrivateError, PrivateStore};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::pg::{TestDb, TlsTestDb};

/// 32 bytes (0 to 31) in base64: the form token and sealing keys.
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn ca_of(tls: &DbTls) -> PathBuf {
    match tls {
        DbTls::VerifyFull { ca_file } => ca_file.clone(),
        DbTls::Off => panic!("a TLS test database has a CA"),
    }
}

/// Both databases' TLS rows at verify-full, with `ca` as their CA file.
fn tls_rows(ca: &std::path::Path) -> Vec<(String, String)> {
    let ca = ca.to_str().expect("utf-8").to_owned();
    vec![
        ("SIGILLR_INDEX_DATABASE_TLS".into(), "verify-full".into()),
        ("SIGILLR_INDEX_DATABASE_CA_FILE".into(), ca.clone()),
        ("SIGILLR_PRIVATE_DATABASE_TLS".into(), "verify-full".into()),
        ("SIGILLR_PRIVATE_DATABASE_CA_FILE".into(), ca),
    ]
}

/// Runs the `sigillr` binary with exactly `env`.
fn sigillr(args: &[&str], env: Vec<(String, String)>) -> Output {
    Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(args)
    .env_clear()
    .envs(env)
    .output()
    .expect("sigillr runs")
}

fn said(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// MNT-004 R-1: with both TLS rows verify-full and the server's CA, `sigillr migrate`,
/// `sigillr index prepare` and the service all reach the TLS-only server, and every client
/// backend of the test database is encrypted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn database_connection_verifies_the_server() {
    let db = TlsTestDb::new();
    let ca = ca_of(&db.tls());

    // (1) the migration job, private store only (no registry source)
    let mut env = tls_rows(&ca);
    env.push(("SIGILLR_PRIVATE_DATABASE_URL".into(), db.url().to_owned()));
    let out = sigillr(&["migrate"], env);
    assert_eq!(out.status.code(), Some(0), "migrate: {}", said(&out));

    // (2) an index command
    let mut reg = TempRegistry::new();
    let from = reg.path().to_str().expect("utf-8").to_owned();
    let mut env = tls_rows(&ca);
    env.push(("SIGILLR_INDEX_DATABASE_URL".into(), db.url().to_owned()));
    let out = sigillr(&["index", "prepare", "--from", &from], env);
    assert_eq!(out.status.code(), Some(0), "index prepare: {}", said(&out));

    // (3) the service, both databases on the TLS server
    reg.close();
    let private = PrivateStore::connect(PrivateConfig::new(
        SecretString::from(db.url().to_owned()),
        db.tls(),
    ))
    .await
    .expect("connect the private store");
    private
        .registry_head()
        .record_first(&reg.config().origin, reg.root(), None)
        .await
        .expect("record the first head");
    drop(private);
    let mut vars: BTreeMap<String, String> = tls_rows(&ca).into_iter().collect();
    for (k, v) in [
        ("SIGILLR_REGISTRY_PATH", from.clone()),
        (
            "SIGILLR_REGISTRY_SIGNING_KEY_FILE",
            reg.signing_key_path().to_str().expect("utf-8").to_owned(),
        ),
        ("SIGILLR_INDEX_DATABASE_URL", db.url().to_owned()),
        ("SIGILLR_PRIVATE_DATABASE_URL", db.url().to_owned()),
        ("SIGILLR_PUBLIC_ORIGIN", reg.config().origin.clone()),
        (
            "SIGILLR_TLS_CERT_FILE",
            "/run/secrets/tls/tls.crt".to_owned(),
        ),
        (
            "SIGILLR_TLS_KEY_FILE",
            "/run/secrets/tls/tls.key".to_owned(),
        ),
        ("SIGILLR_CSRF_KEY", KEY.to_owned()),
        ("SIGILLR_SEAL_KEY", KEY.to_owned()),
    ] {
        vars.insert(k.into(), v);
    }
    let config = Config::from_map(&vars).expect("config");
    let service = sigillr::service::Service::start(config)
        .await
        .expect("the service starts over verified TLS");
    let ready = service.readiness().await;
    assert!(ready.index && ready.private, "{:?}", ready.problems);
    let (ssl, all) = db.ssl_backends();
    assert!(
        all >= 2,
        "the service holds connections to both databases: {all}"
    );
    assert_eq!(
        ssl, all,
        "every client backend of the test database uses TLS"
    );
    drop(service);
}

/// The ways TLS must fail: (a) a CA that signed nothing here, (b) a host name the certificate
/// does not carry, (c) a server that offers no TLS. Each as `(what, url, tls)`.
fn refused_cases(db: &TlsTestDb, plain: &TestDb) -> Vec<(&'static str, String, DbTls)> {
    vec![
        ("untrusted CA", db.url().to_owned(), db.untrusted_tls()),
        ("wrong name", db.url_with_wrong_name(), db.tls()),
        ("no TLS offered", plain.url().to_owned(), db.tls()),
    ]
}

/// MNT-004 R-2: each refused case fails at once, as a TLS refusal, for both databases; the
/// migration job exits non-zero naming the private store without the address; and the server
/// shows no backend from any refused attempt, so nothing fell back to plaintext.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn database_without_valid_tls_is_refused() {
    let db = TlsTestDb::new();
    let plain = TestDb::new();
    let before = db.ssl_backends();

    for (what, url, tls) in refused_cases(&db, &plain) {
        let started = Instant::now();
        match Index::connect(IndexConfig::new(
            SecretString::from(url.clone()),
            tls.clone(),
        ))
        .await
        {
            Err(IndexError::Unavailable(e)) => {
                assert!(e.is_tls_refusal(), "index, {what}: not a TLS refusal: {e}")
            }
            other => panic!("index, {what}: expected Unavailable, got {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "index, {what}: retried ({:?})",
            started.elapsed()
        );

        let started = Instant::now();
        match PrivateStore::connect(PrivateConfig::new(SecretString::from(url), tls)).await {
            Err(PrivateError::Unavailable(e)) => {
                assert!(
                    e.is_tls_refusal(),
                    "private store, {what}: not a TLS refusal: {e}"
                )
            }
            other => panic!("private store, {what}: expected Unavailable, got {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "private store, {what}: retried ({:?})",
            started.elapsed()
        );
    }

    // (d) the migration job with case (a)'s settings
    let mut env = tls_rows(&ca_of(&db.untrusted_tls()));
    env.push(("SIGILLR_PRIVATE_DATABASE_URL".into(), db.url().to_owned()));
    let out = sigillr(&["migrate"], env);
    let text = said(&out);
    assert_ne!(out.status.code(), Some(0), "migrate: {text}");
    assert!(
        text.contains("private store"),
        "names the private store: {text}"
    );
    assert!(
        !text.contains(db.url()) && !text.contains(":postgres@"),
        "the address or its password was printed: {text}"
    );

    assert_eq!(
        db.ssl_backends(),
        before,
        "no refused attempt left a backend, plaintext or not"
    );
}
