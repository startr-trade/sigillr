//! FTR-006: the instance document, served on the public host without a certificate and printed
//! by `sigillr instance` with the same bytes.

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use sigillr::config::Config;
use sigillr::instance::FileInstanceSource;
use sigillr_api::instance::InstanceSource;
use support::{TestCa, TestServer};

/// R-1: the public host answers the document to a client with no certificate.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn instance_document_served_without_certificate() {
    let server = TestServer::start().await;
    let res = server
        .public()
        .get_json("/.well-known/sigillr-instance.json")
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.header("content-type"), Some("application/json"));
    assert_eq!(res.header("cache-control"), Some("public, max-age=60"));
    let doc = res.json();
    let origin = sigillr_testkit::TEST_ORIGIN;
    assert_eq!(doc["format"], 1);
    assert_eq!(doc["origin"], origin);
    assert_eq!(doc["name"], origin);
    assert_eq!(doc["oidc_issuer"], origin);
    assert_eq!(doc["registry_clone_url"], format!("{origin}/registry.git"));
    let pin = |f: &str| sigillr_pki::tls_pin(&std::fs::read(TestCa::path(f)).expect("fixture"));
    assert_eq!(
        doc["tls_pins"]["public_host"]["current"],
        serde_json::json!([pin("server_public.chain.pem").expect("pin")])
    );
    assert_eq!(
        doc["tls_pins"]["certificate_host"]["current"],
        serde_json::json!([pin("server_login.chain.pem").expect("pin")])
    );
    assert_eq!(
        doc["tls_pins"]["public_host"]["next"],
        serde_json::json!([])
    );
    let keys = doc["registry_signing_keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 1, "{}", res.body);
    assert_eq!(keys[0]["role"], "service");
    let key = keys[0]["key"].as_str().expect("key");
    assert!(key.starts_with("ssh-ed25519 "), "{key}");
    assert!(
        keys[0]["fingerprint"]
            .as_str()
            .is_some_and(|f| f.starts_with("SHA256:"))
    );
    // Nothing of the private key.
    assert!(!res.body.contains("PRIVATE KEY"));
}

/// An environment of test certificates and a fresh Ed25519 service key; the databases are named
/// but never opened.
fn environment(dir: &std::path::Path) -> BTreeMap<String, String> {
    let fixture = |f: &str| TestCa::path(f).to_str().expect("utf-8").to_owned();
    let key = dir.join("service_ed25519");
    sigillr_testkit::write_ed25519_key(&key);
    let next = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sigillr-client/tests/all/fixtures/pin_b.cert.pem");
    let csrf = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    [
        (
            "SIGILLR_REGISTRY_PATH",
            "/nonexistent/registry.git".to_owned(),
        ),
        (
            "SIGILLR_REGISTRY_SIGNING_KEY_FILE",
            key.to_str().expect("utf-8").to_owned(),
        ),
        (
            "SIGILLR_INDEX_DATABASE_URL",
            "postgres://u:p@db.invalid/index".to_owned(),
        ),
        (
            "SIGILLR_PRIVATE_DATABASE_URL",
            "postgres://u:p@db.invalid/private".to_owned(),
        ),
        (
            "SIGILLR_PUBLIC_ORIGIN",
            "https://sigillr.example".to_owned(),
        ),
        (
            "SIGILLR_CERT_ORIGIN",
            "https://login.sigillr.example".to_owned(),
        ),
        ("SIGILLR_TLS_CERT_FILE", fixture("server_public.chain.pem")),
        (
            "SIGILLR_TLS_KEY_FILE",
            fixture("server_public.test-key.pem"),
        ),
        (
            "SIGILLR_TLS_NEXT_CERT_FILE",
            next.to_str().expect("utf-8").to_owned(),
        ),
        (
            "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE",
            fixture("server_login.chain.pem"),
        ),
        (
            "SIGILLR_CERT_ORIGIN_TLS_KEY_FILE",
            fixture("server_login.test-key.pem"),
        ),
        ("SIGILLR_CSRF_KEY", csrf.to_owned()),
        ("SIGILLR_SEAL_KEY", csrf.to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

/// R-2: `sigillr instance` prints, byte for byte, what the service serves.
#[tokio::test]
async fn instance_document_matches_cli_output() {
    let dir = tempfile::tempdir().expect("temp dir");
    let vars = environment(dir.path());
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .arg("instance")
    .env_clear()
    .envs(&vars)
    .output()
    .expect("run sigillr instance");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).expect("utf-8");

    let config = Config::from_map(&vars).expect("configuration");
    let source = FileInstanceSource::new(Arc::new(config));
    let built = source.document().expect("document").to_json();
    assert_eq!(printed, built);

    let r = sigillr_api::instance::respond(&source);
    assert_eq!(r.status(), 200);
    let body = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), printed.as_bytes());

    // The next pin and the certificate host are in it; the document ends with one newline.
    let doc: serde_json::Value = serde_json::from_str(&printed).expect("JSON");
    assert_eq!(
        doc["tls_pins"]["public_host"]["next"],
        serde_json::json!(["sha256//EuRJqysZkQ2eFqBiqvs4qZA1vhdR59e8yPJ50XByH/U="])
    );
    assert_eq!(doc["certificate_host"], "https://login.sigillr.example");
    assert!(printed.ends_with("}\n"));

    // An unreadable file: exit 1, naming the setting and not the path.
    let mut broken = vars.clone();
    broken.insert(
        "SIGILLR_TLS_CERT_FILE".into(),
        dir.path()
            .join("missing.pem")
            .to_str()
            .expect("utf-8")
            .into(),
    );
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .arg("instance")
    .env_clear()
    .envs(&broken)
    .output()
    .expect("run sigillr instance");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("cannot read the instance document: SIGILLR_TLS_CERT_FILE"),
        "{err}"
    );
    assert!(!err.contains("missing.pem"), "{err}");

    // A configuration error: exit 78.
    let mut bad = vars;
    bad.remove("SIGILLR_PUBLIC_ORIGIN");
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .arg("instance")
    .env_clear()
    .envs(&bad)
    .output()
    .expect("run sigillr instance");
    assert_eq!(out.status.code(), Some(78));
}
