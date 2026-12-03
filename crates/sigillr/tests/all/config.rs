//! FEAT-022: configuration from the environment with the documented defaults.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use secrecy::ExposeSecret;
use sigillr::config::{Config, Default, SETTINGS, Source, parse, setting};

const INDEX_URL: &str = "postgres://sigillr:index-pw@db.internal/index";
const PRIVATE_URL: &str = "postgresql://sigillr:private-pw@db.internal/private";
/// 32 bytes (0 to 31) in base64.
const CSRF_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
/// The sealing key (FEAT-018): the same 32 bytes.
const SEAL_KEY: &str = CSRF_KEY;

/// Only the required settings.
fn required() -> BTreeMap<String, String> {
    [
        ("SIGILLR_REGISTRY_PATH", "/var/lib/sigillr/registry.git"),
        (
            "SIGILLR_REGISTRY_SIGNING_KEY_FILE",
            "/run/secrets/signing_key",
        ),
        ("SIGILLR_INDEX_DATABASE_URL", INDEX_URL),
        ("SIGILLR_PRIVATE_DATABASE_URL", PRIVATE_URL),
        ("SIGILLR_PUBLIC_ORIGIN", "https://sigillr.example"),
        ("SIGILLR_TLS_CERT_FILE", "/run/secrets/tls/tls.crt"),
        ("SIGILLR_TLS_KEY_FILE", "/run/secrets/tls/tls.key"),
        ("SIGILLR_CSRF_KEY", CSRF_KEY),
        ("SIGILLR_SEAL_KEY", SEAL_KEY),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

/// The guide's table: (variable, default text) per row, backticks stripped.
fn documented() -> Vec<(String, String)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/guide/configuration.md"
    );
    let text = std::fs::read_to_string(path).expect("docs/guide/configuration.md");
    let mut rows = Vec::new();
    let mut header: Option<Vec<String>> = None;
    for line in text.lines().filter(|l| l.starts_with('|')) {
        let cells: Vec<String> = line
            .trim_matches('|')
            .split('|')
            .map(|c| c.trim().trim_matches('`').to_owned())
            .collect();
        match &header {
            None => header = Some(cells),
            Some(_) if cells.iter().all(|c| c.chars().all(|ch| ch == '-')) => {}
            Some(h) => {
                let col = |name: &str| h.iter().position(|c| c == name).expect(name);
                rows.push((
                    cells[col("Variable")].clone(),
                    cells[col("Default")].clone(),
                ));
            }
        }
    }
    rows
}

fn dur(text: &str) -> Duration {
    parse::duration(text).expect("a duration")
}

fn default_text(env: &str) -> &'static str {
    match setting(env).expect("a setting").default {
        Default::Value(v) => v,
        d => panic!("{env} has no default value: {d:?}"),
    }
}

/// R-1: the guide's variables and defaults are SETTINGS', and `from_map` applies them.
#[test]
fn defaults_match_configuration_doc() {
    let doc = documented();
    let doc_vars: Vec<&str> = doc.iter().map(|(v, _)| v.as_str()).collect();
    let code_vars: Vec<&str> = SETTINGS.iter().map(|s| s.env).collect();
    assert_eq!(doc_vars, code_vars, "the guide's variables are SETTINGS'");
    for (var, text) in &doc {
        let s = setting(var).expect("in SETTINGS");
        let expected = match text.as_str() {
            "required" => Default::Required,
            "unset" => Default::Unset,
            _ => Default::Value(Box::leak(text.clone().into_boxed_str())),
        };
        assert_eq!(s.default, expected, "{var}'s documented default");
    }

    let c = Config::from_map(&required()).expect("required settings suffice");
    let w = &c.web;
    assert_eq!(w.cert_origin, None);
    assert_eq!(w.tls.cert_file.to_str(), Some("/run/secrets/tls/tls.crt"));
    assert_eq!(w.tls.key_file.to_str(), Some("/run/secrets/tls/tls.key"));
    assert_eq!(w.cert_origin_tls, None);
    assert_eq!(w.accepted_issuers, None);
    assert_eq!(
        w.key_ticket_ttl,
        dur(default_text("SIGILLR_KEY_TICKET_TTL"))
    );
    assert_eq!(
        w.shutdown_grace,
        dur(default_text("SIGILLR_SHUTDOWN_GRACE"))
    );
    let csrf = setting("SIGILLR_CSRF_KEY").expect("in SETTINGS");
    assert_eq!(
        c.shown(csrf),
        "(set)",
        "the form token key is never printed"
    );
    assert_eq!(c.public_origin.as_str(), "https://sigillr.example/");
    assert_eq!(c.listen, default_text("SIGILLR_LISTEN").parse().unwrap());
    assert_eq!(c.log.filter, default_text("SIGILLR_LOG"));
    assert_eq!(c.log.format, None);
    assert_eq!(
        c.registry.path.to_str(),
        Some("/var/lib/sigillr/registry.git")
    );
    assert_eq!(
        c.registry.signing_key.to_str(),
        Some("/run/secrets/signing_key")
    );
    assert_eq!(c.registry.extra_signers, None);
    assert_eq!(c.registry.origin, "https://sigillr.example");
    assert_eq!(c.registry.committer_host, "sigillr.example");
    assert_eq!(
        c.registry.gc_every.to_string(),
        default_text("SIGILLR_REGISTRY_GC_EVERY")
    );
    assert_eq!(c.index.database_url.expose_secret(), INDEX_URL);
    assert_eq!(
        c.index.max_connections.to_string(),
        default_text("SIGILLR_INDEX_MAX_CONNECTIONS")
    );
    assert_eq!(c.index.max_connections, 10);
    assert_eq!(
        c.index.follow_interval,
        dur(default_text("SIGILLR_INDEX_FOLLOW_INTERVAL"))
    );
    assert_eq!(
        c.index.catchup_timeout,
        dur(default_text("SIGILLR_INDEX_CATCHUP_TIMEOUT"))
    );
    assert_eq!(c.private.database_url.expose_secret(), PRIVATE_URL);
    assert_eq!(
        c.private.max_connections.to_string(),
        default_text("SIGILLR_PRIVATE_MAX_CONNECTIONS")
    );
    assert_eq!(
        Duration::try_from(c.private.keep_ended_grants).unwrap(),
        dur(default_text("SIGILLR_PRIVATE_KEEP_ENDED_GRANTS"))
    );
    assert_eq!(
        c.lookup_cache_max_age,
        dur(default_text("SIGILLR_LOOKUP_CACHE_MAX_AGE"))
    );
    let l = &c.lifetimes;
    assert_eq!(
        l.waiting_window,
        dur(default_text("SIGILLR_WAITING_WINDOW"))
    );
    assert_eq!(l.auth_code, dur(default_text("SIGILLR_AUTH_CODE_LIFETIME")));
    assert_eq!(l.id_token, dur(default_text("SIGILLR_ID_TOKEN_LIFETIME")));
    assert_eq!(
        l.access_token,
        dur(default_text("SIGILLR_ACCESS_TOKEN_LIFETIME"))
    );
    assert_eq!(l.access_token, Duration::from_secs(600));
    assert_eq!(l.refresh_idle, dur(default_text("SIGILLR_REFRESH_IDLE")));
    assert_eq!(
        l.refresh_absolute,
        dur(default_text("SIGILLR_REFRESH_ABSOLUTE"))
    );
    assert_eq!(
        l.revocation_cache_max,
        dur(default_text("SIGILLR_REVOCATION_CACHE_MAX"))
    );
    assert_eq!(
        c.disable.finaliser_interval,
        dur(default_text("SIGILLR_DISABLE_FINALISER_INTERVAL"))
    );
    assert_eq!(
        c.disable.logout_wait,
        dur(default_text("SIGILLR_DISABLE_LOGOUT_WAIT"))
    );
    assert_eq!(
        c.disable.cooldown,
        dur(default_text("SIGILLR_DISABLE_COOLDOWN"))
    );
    assert!(c.unknown.is_empty());
    for (s, source) in c.sources() {
        let given = required().contains_key(s.env);
        assert_eq!(
            source,
            if given { Source::Env } else { Source::Default },
            "{}",
            s.env
        );
    }
}

/// A secret given as `_FILE` is read (trailing newline stripped) and never printed.
#[test]
fn secret_file_variant_is_read_and_never_printed() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("index_url");
    std::fs::write(&file, format!("{INDEX_URL}\n")).unwrap();
    let mut vars = required();
    vars.remove("SIGILLR_INDEX_DATABASE_URL");
    vars.insert(
        "SIGILLR_INDEX_DATABASE_URL_FILE".into(),
        file.to_str().unwrap().into(),
    );
    let c = Config::from_map(&vars).expect("valid");
    assert_eq!(c.index.database_url.expose_secret(), INDEX_URL);
    let idx = setting("SIGILLR_INDEX_DATABASE_URL").unwrap();
    assert!(
        c.sources()
            .iter()
            .any(|(s, src)| s.env == idx.env && *src == Source::File)
    );
    assert!(
        c.unknown.is_empty(),
        "the _FILE form is known: {:?}",
        c.unknown
    );

    let shown = sigillr::config::show(&c);
    assert!(
        shown.contains("SIGILLR_INDEX_DATABASE_URL = (set) (file)"),
        "{shown}"
    );
    assert!(
        shown.contains("SIGILLR_PRIVATE_DATABASE_URL = (set) (env)"),
        "{shown}"
    );
    assert!(
        !shown.contains("index-pw") && !shown.contains("private-pw"),
        "{shown}"
    );
    assert!(
        !format!("{c:?}").contains("index-pw"),
        "Debug leaks a secret"
    );

    // An invalid secret's error never repeats it.
    let mut vars = required();
    vars.insert(
        "SIGILLR_PRIVATE_DATABASE_URL".into(),
        "mysql://u:private-pw@h/db".into(),
    );
    let e = Config::from_map(&vars).unwrap_err().to_string();
    assert!(
        e.contains("SIGILLR_PRIVATE_DATABASE_URL") && !e.contains("private-pw"),
        "{e}"
    );

    // `config show` prints the same, from the real environment.
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(["config", "show"])
    .env_clear()
    .envs(&required())
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SIGILLR_LISTEN = 0.0.0.0:8443 (default)"),
        "{stdout}"
    );
    assert!(!stdout.contains("index-pw"), "{stdout}");
}

/// Setting both `X` and `X_FILE` is invalid.
#[test]
fn both_value_and_file_is_invalid() {
    let mut vars = required();
    vars.insert(
        "SIGILLR_INDEX_DATABASE_URL_FILE".into(),
        "/run/secrets/index".into(),
    );
    let e = Config::from_map(&vars).unwrap_err();
    assert!(e.missing.is_empty());
    assert_eq!(e.invalid.len(), 1);
    assert_eq!(e.invalid[0].0.env, "SIGILLR_INDEX_DATABASE_URL");
    assert!(
        e.to_string().contains(
            "set either SIGILLR_INDEX_DATABASE_URL or SIGILLR_INDEX_DATABASE_URL_FILE, not both"
        ),
        "{e}"
    );
}

/// Security lifetimes may only be shortened from their defaults.
#[test]
fn lifetimes_may_only_be_shortened() {
    let mut vars = required();
    vars.insert("SIGILLR_ACCESS_TOKEN_LIFETIME".into(), "5m".into());
    let c = Config::from_map(&vars).expect("shorter is accepted");
    assert_eq!(c.lifetimes.access_token, Duration::from_secs(300));

    vars.insert("SIGILLR_ACCESS_TOKEN_LIFETIME".into(), "11m".into());
    vars.insert("SIGILLR_REFRESH_ABSOLUTE".into(), "31d".into());
    let e = Config::from_map(&vars).unwrap_err();
    let text = e.to_string();
    assert_eq!(e.invalid.len(), 2, "{text}");
    assert!(
        text.contains("SIGILLR_ACCESS_TOKEN_LIFETIME")
            && text.contains("may only be shortened, at most 10m"),
        "{text}"
    );
    assert!(text.contains("SIGILLR_REFRESH_ABSOLUTE"), "{text}");
}

/// FTR-009 R-1 support: the pushed request lifetime may only be shortened, and not below 10 s.
#[test]
fn par_lifetime_may_only_be_shortened() {
    let mut vars = required();
    let c = Config::from_map(&vars).expect("the defaults");
    assert_eq!(c.oidc.par_lifetime, Duration::from_secs(60));
    assert!(!c.oidc.require_par);

    vars.insert("SIGILLR_PAR_LIFETIME".into(), "30s".into());
    vars.insert("SIGILLR_REQUIRE_PAR".into(), "true".into());
    let c = Config::from_map(&vars).expect("shorter is accepted");
    assert_eq!(c.oidc.par_lifetime, Duration::from_secs(30));
    assert!(c.oidc.require_par);

    vars.insert("SIGILLR_PAR_LIFETIME".into(), "61s".into());
    let e = Config::from_map(&vars).unwrap_err();
    let text = e.to_string();
    assert!(
        text.contains("SIGILLR_PAR_LIFETIME")
            && text.contains("may only be shortened, at most 60s"),
        "{text}"
    );

    vars.insert("SIGILLR_PAR_LIFETIME".into(), "5s".into());
    let e = Config::from_map(&vars).unwrap_err();
    let text = e.to_string();
    assert!(
        text.contains("SIGILLR_PAR_LIFETIME") && text.contains("must be at least 10s"),
        "{text}"
    );
}

/// FEAT-029 support: the introspection token cap and the per-client rate are read, with their
/// defaults 8192 and 50, and must be whole numbers of at least 1.
#[test]
fn token_endpoint_settings_are_read() {
    let mut vars = required();
    let c = Config::from_map(&vars).expect("the defaults");
    assert_eq!(c.oidc.introspection_max_token_bytes, 8192);
    assert_eq!(c.oidc.client_rps, 50);

    vars.insert(
        "SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES".into(),
        "4096".into(),
    );
    vars.insert("SIGILLR_OIDC_CLIENT_RPS".into(), "200".into());
    let c = Config::from_map(&vars).expect("set");
    assert_eq!(c.oidc.introspection_max_token_bytes, 4096);
    assert_eq!(c.oidc.client_rps, 200);

    vars.insert("SIGILLR_OIDC_CLIENT_RPS".into(), "0".into());
    let text = Config::from_map(&vars).unwrap_err().to_string();
    assert!(text.contains("SIGILLR_OIDC_CLIENT_RPS"), "{text}");
}

/// An unknown `SIGILLR_*` variable is reported for a warning, and is not an error.
#[test]
fn unknown_sigillr_variable_warns() {
    let mut vars = required();
    vars.insert("SIGILLR_LISTENN".into(), "0.0.0.0:1".into());
    vars.insert("SIGILLR_LISTEN_FILE".into(), "/x".into());
    vars.insert("SIGILLR_ACCEPTED_ISSUERS".into(), "reserved".into());
    vars.insert("PATH".into(), "/bin".into());
    let c = Config::from_map(&vars).expect("unknown variables are not errors");
    assert_eq!(
        c.unknown,
        vec![
            "SIGILLR_LISTENN".to_owned(),
            "SIGILLR_LISTEN_FILE".to_owned()
        ]
    );

    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(["config", "show"])
    .env_clear()
    .envs(&required())
    .env("SIGILLR_LISTENN", "0.0.0.0:1")
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("SIGILLR_LISTENN"), "{stderr}");
}

/// A free loopback address: bound, then released.
fn free_addr() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn serve(vars: &[(&str, &str)]) -> (std::process::Output, Duration) {
    let started = std::time::Instant::now();
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .arg("serve")
    .env_clear()
    .envs(vars.iter().copied())
    .output()
    .unwrap();
    (out, started.elapsed())
}

/// R-2: without the registry location or the index database, `serve` exits 78 at once, names
/// each missing setting on its own line, and binds nothing.
#[test]
fn missing_required_setting_refuses_start() {
    let addr = free_addr().to_string();
    let base = [
        ("SIGILLR_PUBLIC_ORIGIN", "https://sigillr.example"),
        ("SIGILLR_PRIVATE_DATABASE_URL", PRIVATE_URL),
        ("SIGILLR_LISTEN", addr.as_str()),
    ];
    let (out, took) = serve(&base);
    assert_eq!(out.status.code(), Some(78));
    assert!(took < Duration::from_secs(2), "took {took:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    for var in ["SIGILLR_REGISTRY_PATH", "SIGILLR_INDEX_DATABASE_URL"] {
        assert_eq!(
            lines.iter().filter(|l| l.contains(var)).count(),
            1,
            "{var}: {stderr}"
        );
    }
    assert!(
        std::net::TcpStream::connect(&addr).is_err(),
        "nothing listens on {addr}"
    );

    // Only the index database missing: only it is named. (The registry signing key, required
    // since the design was written, is given too.)
    let dir = tempfile::tempdir().unwrap();
    let registry = dir.path().to_str().unwrap();
    let key = dir.path().join("signing_key");
    let key = key.to_str().unwrap();
    let mut vars = base.to_vec();
    vars.push(("SIGILLR_REGISTRY_PATH", registry));
    vars.push(("SIGILLR_REGISTRY_SIGNING_KEY_FILE", key));
    vars.push(("SIGILLR_TLS_CERT_FILE", "/run/secrets/tls/tls.crt"));
    vars.push(("SIGILLR_TLS_KEY_FILE", "/run/secrets/tls/tls.key"));
    vars.push(("SIGILLR_CSRF_KEY", CSRF_KEY));
    vars.push(("SIGILLR_SEAL_KEY", SEAL_KEY));
    let (out, took) = serve(&vars);
    assert_eq!(out.status.code(), Some(78));
    assert!(took < Duration::from_secs(2), "took {took:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "missing required setting SIGILLR_INDEX_DATABASE_URL (index database)"
    );
    assert!(
        std::net::TcpStream::connect(&addr).is_err(),
        "nothing listens on {addr}"
    );
}

/// Durations take the `humantime` notation and refuse zero and nonsense.
#[test]
fn durations_parse_in_humantime_notation() {
    assert_eq!(dur("60s"), Duration::from_secs(60));
    assert_eq!(dur("5m"), Duration::from_secs(300));
    assert_eq!(dur("48h"), Duration::from_secs(48 * 3600));
    assert_eq!(dur("7d"), Duration::from_secs(7 * 86_400));
    assert_eq!(dur("1h 30m"), Duration::from_secs(5400));
    assert_eq!(dur("250ms"), Duration::from_millis(250));
    for bad in ["", "0s", "5", "m", "5x", "-5s", "99999999999999999999s"] {
        assert!(parse::duration(bad).is_err(), "{bad:?}");
    }
}

/// FEAT-022 R-2 (failure handling), as DEF-008 changed it: the private store holds the last
/// verified registry head, so it is required at start; unreachable, the start is refused (exit
/// 1) after the retry schedule. `Service::start` needs an index, so this uses the index's
/// `TestDb`.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn service_refuses_start_when_private_store_unreachable() {
    let mut reg = sigillr_testkit::TempRegistry::new();
    reg.close();
    let db = sigillr_testkit::pg::TestDb::new();
    let mut vars = required();
    vars.insert(
        "SIGILLR_REGISTRY_PATH".into(),
        reg.path().to_str().expect("utf8").into(),
    );
    vars.insert(
        "SIGILLR_REGISTRY_SIGNING_KEY_FILE".into(),
        reg.signing_key_path().to_str().expect("utf8").into(),
    );
    vars.insert("SIGILLR_INDEX_DATABASE_URL".into(), db.url().into());
    vars.insert(
        "SIGILLR_PRIVATE_DATABASE_URL".into(),
        "postgres://u:p@127.0.0.1:1/private".into(),
    );
    vars.insert("SIGILLR_PUBLIC_ORIGIN".into(), reg.config().origin.clone());
    let config = Config::from_map(&vars).expect("config");
    let Err(e) = sigillr::service::Service::start(config).await else {
        panic!("started without the private store");
    };
    assert!(
        matches!(e, sigillr::service::StartError::Private(_)),
        "{e:?}"
    );
    assert_eq!(sigillr::service::exit_code(&e), 1);
    assert!(
        e.to_string().starts_with("cannot reach the private store"),
        "{e}"
    );
}

/// FTR-001: without an endpoint there is no audit sink configuration (development); with one,
/// the bucket, the writer credential and the spool directory are required, the secret is never
/// shown, and the retention may only be lengthened.
#[test]
fn audit_settings_required_with_endpoint() {
    let c = Config::from_map(&required()).expect("required settings suffice");
    assert!(c.audit.is_none());

    let mut vars = required();
    vars.insert(
        "SIGILLR_AUDIT_S3_ENDPOINT".into(),
        "https://s3.example".into(),
    );
    let e = Config::from_map(&vars).expect_err("incomplete audit settings");
    let missing: Vec<&str> = e.missing.iter().map(|s| s.env).collect();
    for env in [
        "SIGILLR_AUDIT_S3_BUCKET",
        "SIGILLR_AUDIT_S3_ACCESS_KEY_ID",
        "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY",
        "SIGILLR_AUDIT_SPOOL_DIR",
    ] {
        assert!(missing.contains(&env), "{env} missing: {missing:?}");
    }

    for (k, v) in [
        ("SIGILLR_AUDIT_S3_BUCKET", "sigillr-audit"),
        ("SIGILLR_AUDIT_S3_ACCESS_KEY_ID", "writer"),
        ("SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY", "s3cr3t"),
        ("SIGILLR_AUDIT_SPOOL_DIR", "/var/lib/sigillr/audit"),
    ] {
        vars.insert(k.into(), v.into());
    }
    let c = Config::from_map(&vars).expect("complete audit settings");
    let a = c.audit.as_ref().expect("the S3 sink is configured");
    assert_eq!(a.bucket, "sigillr-audit");
    assert_eq!(a.region, "us-east-1");
    assert_eq!(a.retention, std::time::Duration::from_secs(2557 * 86_400));
    assert_eq!(a.spool_max_bytes, 1 << 30);
    assert_eq!(a.batch_max_bytes, 1 << 20);
    assert_eq!(a.batch_max_age, std::time::Duration::from_secs(5));
    let secret = setting("SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY").expect("in SETTINGS");
    assert_eq!(c.shown(secret), "(set)");
    assert!(
        !format!("{a:?}").contains("s3cr3t"),
        "Debug redacts the secret"
    );

    vars.insert("SIGILLR_AUDIT_RETENTION".into(), "365d".into());
    let e = Config::from_map(&vars).expect_err("a shorter retention");
    assert!(
        e.invalid
            .iter()
            .any(|(s, why)| s.env == "SIGILLR_AUDIT_RETENTION" && why.contains("lengthened")),
        "{e}"
    );
}

/// A started service over a fresh index (the private store unreachable, which start allows) with
/// `extra` settings on top of the required ones.
async fn service_with(
    extra: &[(&str, &str)],
) -> (
    sigillr::service::Service,
    sigillr_testkit::pg::TestDb,
    sigillr_testkit::TempRegistry,
) {
    let mut reg = sigillr_testkit::TempRegistry::new();
    reg.close();
    let db = sigillr_testkit::pg::TestDb::new();
    let mut vars = required();
    vars.insert(
        "SIGILLR_REGISTRY_PATH".into(),
        reg.path().to_str().expect("utf8").into(),
    );
    vars.insert(
        "SIGILLR_REGISTRY_SIGNING_KEY_FILE".into(),
        reg.signing_key_path().to_str().expect("utf8").into(),
    );
    vars.insert("SIGILLR_INDEX_DATABASE_URL".into(), db.url().into());
    // DEF-008 made the private store required at start, with the registry's head recorded: it is
    // the index's TestDb, migrated, with the first head recorded as the test server does.
    let private = sigillr_private::PrivateStore::connect(sigillr_private::PrivateConfig::new(
        secrecy::SecretString::from(db.url().to_owned()),
        db.tls(),
    ))
    .await
    .expect("connect the private store");
    private.migrate().await.expect("migrate the private store");
    private
        .registry_head()
        .record_first(&reg.config().origin, reg.root(), None)
        .await
        .expect("record the first head");
    vars.insert("SIGILLR_PRIVATE_DATABASE_URL".into(), db.url().into());
    vars.insert("SIGILLR_PUBLIC_ORIGIN".into(), reg.config().origin.clone());
    for (k, v) in extra {
        vars.insert((*k).into(), (*v).into());
    }
    let config = Config::from_map(&vars).expect("config");
    let service = sigillr::service::Service::start(config)
        .await
        .expect("starts");
    (service, db, reg)
}

/// A writer into a shared buffer, for capturing the start log.
#[derive(Clone, Default)]
struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The `(person, client)` trust sets, or why the start stopped.
type TrustSets = Result<
    (
        std::sync::Arc<sigillr_pki::TrustAnchors>,
        std::sync::Arc<sigillr_pki::TrustAnchors>,
    ),
    sigillr::serve::ServeError,
>;

/// `trust_sets` run under a subscriber writing into a buffer: its result and the log text.
fn trust_sets_logged(service: &sigillr::service::Service) -> (TrustSets, String) {
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let r = tracing::subscriber::with_default(subscriber, || sigillr::serve::trust_sets(service));
    let log = String::from_utf8(buf.0.lock().unwrap().clone()).expect("utf-8 log");
    (r, log)
}

/// FTR-012 R-5 supporting: a public root file that holds no certificate stops the start with
/// exit code 78, and the message names `SIGILLR_PUBLIC_ROOTS_FILE`.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_roots_file_unusable_stops_start() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-roots.pem");
    std::fs::write(&file, "no certificate here\n").unwrap();
    let (service, _db, _reg) =
        service_with(&[("SIGILLR_PUBLIC_ROOTS_FILE", file.to_str().unwrap())]).await;
    let (r, _) = trust_sets_logged(&service);
    let e = r.expect_err("an unusable public root file stops the start");
    assert_eq!(sigillr::serve::exit_code(&e), 78);
    assert!(
        e.to_string().contains("SIGILLR_PUBLIC_ROOTS_FILE"),
        "message: {e}"
    );
    // Off, the same file is ignored with a warning, and the start goes on.
    let (service, _db2, _reg2) = service_with(&[
        ("SIGILLR_PUBLIC_ROOTS", "false"),
        ("SIGILLR_PUBLIC_ROOTS_FILE", file.to_str().unwrap()),
    ])
    .await;
    let (r, log) = trust_sets_logged(&service);
    assert!(r.is_ok());
    assert!(
        log.contains("SIGILLR_PUBLIC_ROOTS_FILE is ignored: public roots are off"),
        "{log}"
    );
    assert!(log.contains("public=0"), "{log}");
}

/// FTR-012 R-5 supporting: by default the built-in bundle is on, and the start logs its count.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_roots_defaults_on_with_builtin_bundle() {
    let (service, _db, _reg) = service_with(&[]).await;
    assert!(service.config.web.public_roots);
    assert!(service.config.web.public_roots_file.is_none());
    let (r, log) = trust_sets_logged(&service);
    let (person, client) = r.expect("the built-in bundle loads");
    let line = log
        .lines()
        .find(|l| l.contains("accepted issuers: operator=0 public="))
        .unwrap_or_else(|| panic!("no start line: {log}"));
    let n: usize = line
        .rsplit("public=")
        .next()
        .and_then(|t| t.split_whitespace().next())
        .and_then(|t| t.parse().ok())
        .expect("a count");
    assert!(n >= 100, "{line}");
    assert_eq!(person.count(sigillr_pki::AnchorOrigin::Public), n);
    assert_eq!(client.count(sigillr_pki::AnchorOrigin::Public), 0);
}

/// A CA certificate file: the test PKI's root.
fn ca_file() -> String {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/all/fixtures/pki/root.cert.pem")
        .to_str()
        .expect("utf-8")
        .to_owned()
}

/// The required settings with both TLS rows at verify-full.
fn verify_full() -> BTreeMap<String, String> {
    let mut v = required();
    v.insert("SIGILLR_INDEX_DATABASE_TLS".into(), "verify-full".into());
    v.insert("SIGILLR_PRIVATE_DATABASE_TLS".into(), "verify-full".into());
    v
}

fn with_ca(mut v: BTreeMap<String, String>) -> BTreeMap<String, String> {
    v.insert("SIGILLR_INDEX_DATABASE_CA_FILE".into(), ca_file());
    v.insert("SIGILLR_PRIVATE_DATABASE_CA_FILE".into(), ca_file());
    v
}

/// MNT-004 (decided 2026-11-30): with no TLS row set, neither database uses TLS, so a 0.2.0
/// environment still starts; verify-full with a CA file turns verified TLS on, per database.
#[test]
fn database_tls_defaults_to_off() {
    for env in ["SIGILLR_INDEX_DATABASE_TLS", "SIGILLR_PRIVATE_DATABASE_TLS"] {
        assert_eq!(
            setting(env).expect("in SETTINGS").default,
            Default::Value("off")
        );
    }
    let c = Config::from_map(&required()).expect("config");
    assert_eq!(c.index.tls, sigillr_pg::DbTls::Off);
    assert_eq!(c.private.tls, sigillr_pg::DbTls::Off);

    let c = Config::from_map(&with_ca(verify_full())).expect("config");
    let want = sigillr_pg::DbTls::VerifyFull {
        ca_file: ca_file().into(),
    };
    assert_eq!(c.index.tls, want);
    assert_eq!(c.private.tls, want);

    let mut one = required();
    one.insert("SIGILLR_PRIVATE_DATABASE_TLS".into(), "verify-full".into());
    one.insert("SIGILLR_PRIVATE_DATABASE_CA_FILE".into(), ca_file());
    let c = Config::from_map(&one).expect("config");
    assert_eq!(
        c.index.tls,
        sigillr_pg::DbTls::Off,
        "each database on its own"
    );
    assert_eq!(c.private.tls, want);
}

/// MNT-004 R-2: a TLS row is exactly verify-full or off; no unverified mode can be spelled.
#[test]
fn database_tls_rejects_other_values() {
    for env in ["SIGILLR_INDEX_DATABASE_TLS", "SIGILLR_PRIVATE_DATABASE_TLS"] {
        for bad in [
            "require",
            "prefer",
            "disable",
            "allow",
            "verify-ca",
            "on",
            "true",
            "VERIFY-FULL",
            "Off",
        ] {
            let mut v = with_ca(verify_full());
            v.insert(env.into(), bad.into());
            let e = Config::from_map(&v).expect_err(bad);
            assert!(
                e.invalid
                    .iter()
                    .any(|(s, why)| s.env == env && why == "must be verify-full or off"),
                "{env}={bad}: {e}"
            );
            assert!(
                e.to_string().contains(&format!("invalid setting {env}")),
                "{e}"
            );
        }
    }
}

/// MNT-004 R-1: while a TLS row is verify-full its CA file is required, and it must hold a CA
/// certificate.
#[test]
fn database_ca_file_required_when_tls_on() {
    let e = Config::from_map(&verify_full()).expect_err("no CA file");
    let text = e.to_string();
    for (ca, tls) in [
        (
            "SIGILLR_INDEX_DATABASE_CA_FILE",
            "SIGILLR_INDEX_DATABASE_TLS",
        ),
        (
            "SIGILLR_PRIVATE_DATABASE_CA_FILE",
            "SIGILLR_PRIVATE_DATABASE_TLS",
        ),
    ] {
        assert!(
            text.contains(&format!(
                "missing setting {ca} (required while {tls} is verify-full; give the CA file, \
                 or set {tls} to off for a connection without TLS)"
            )),
            "{text}"
        );
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let junk = dir.path().join("junk.pem");
    std::fs::write(&junk, "not a certificate\n").expect("write");
    for bad in [dir.path().join("absent.pem"), junk] {
        let mut v = with_ca(verify_full());
        v.insert(
            "SIGILLR_INDEX_DATABASE_CA_FILE".into(),
            bad.to_str().expect("utf-8").into(),
        );
        let e = Config::from_map(&v).expect_err("a bad CA file");
        assert!(
            e.invalid
                .iter()
                .any(|(s, _)| s.env == "SIGILLR_INDEX_DATABASE_CA_FILE"),
            "{e}"
        );
    }
}

/// MNT-004 R-2: a CA file while TLS is off is refused, so no one believes TLS is on.
#[test]
fn database_ca_file_refused_when_tls_off() {
    let e = Config::from_map(&with_ca(required())).expect_err("CA files while TLS is off");
    let text = e.to_string();
    for (ca, tls) in [
        (
            "SIGILLR_INDEX_DATABASE_CA_FILE",
            "SIGILLR_INDEX_DATABASE_TLS",
        ),
        (
            "SIGILLR_PRIVATE_DATABASE_CA_FILE",
            "SIGILLR_PRIVATE_DATABASE_TLS",
        ),
    ] {
        assert!(
            text.contains(&format!("{ca} is set but {tls} is off")),
            "{text}"
        );
    }
}

/// MNT-004 R-2: a URL whose sslmode or ssl parameters disagree with the TLS row is refused at
/// load, naming the setting and never the URL.
#[test]
fn database_url_sslmode_conflict_refused() {
    let refused = |v: &BTreeMap<String, String>, env: &str| {
        let e = Config::from_map(v).expect_err("refused");
        assert!(e.invalid.iter().any(|(s, _)| s.env == env), "{e}");
        let text = e.to_string();
        assert!(
            !text.contains("index-pw") && !text.contains("private-pw"),
            "{text}"
        );
    };
    // TLS off (required()): only sslmode=disable is accepted
    for mode in ["require", "prefer", "verify-full", "verify-ca"] {
        let mut v = required();
        v.insert(
            "SIGILLR_INDEX_DATABASE_URL".into(),
            format!("{INDEX_URL}?sslmode={mode}"),
        );
        refused(&v, "SIGILLR_INDEX_DATABASE_URL");
    }
    let mut v = required();
    v.insert(
        "SIGILLR_PRIVATE_DATABASE_URL".into(),
        format!("{PRIVATE_URL}?sslmode=disable"),
    );
    Config::from_map(&v).expect("sslmode=disable with TLS off");
    // TLS verify-full: only sslmode=verify-full, and no other ssl parameter
    for query in ["sslmode=disable", "sslmode=require", "sslrootcert=/ca.crt"] {
        let mut v = with_ca(verify_full());
        v.insert(
            "SIGILLR_PRIVATE_DATABASE_URL".into(),
            format!("{PRIVATE_URL}?{query}"),
        );
        refused(&v, "SIGILLR_PRIVATE_DATABASE_URL");
    }
    let mut v = with_ca(verify_full());
    v.insert(
        "SIGILLR_INDEX_DATABASE_URL".into(),
        format!("{INDEX_URL}?sslmode=verify-full"),
    );
    Config::from_map(&v).expect("sslmode=verify-full with TLS verify-full");
}

/// FEAT-048 R-1 support: the rate limits are read as `<max>/<seconds>`, with their documented
/// defaults, and a malformed limit or prefix is refused by name.
#[test]
fn limit_spec_parses() {
    use sigillr_api::ratelimit::{Class, Limit, parse_limit};

    assert_eq!(
        parse_limit("5/3600"),
        Ok(Limit {
            max: 5,
            window: Duration::from_secs(3600)
        })
    );
    assert_eq!(
        parse_limit(" 120 / 60 ").map(|l| (l.max, l.window.as_secs())),
        Ok((120, 60))
    );
    for bad in [
        "", "5", "5/", "/60", "0/60", "5/0", "-1/60", "5/1h", "a/b", "5/60/1",
    ] {
        assert!(parse_limit(bad).is_err(), "{bad:?} accepted");
    }

    let c = Config::from_map(&required()).expect("defaults");
    let l = &c.limits;
    let at = |class| {
        l.limits
            .get(&class)
            .map(|l: &Limit| (l.max, l.window.as_secs()))
    };
    assert_eq!(at(Class::Signup), Some((5, 3600)));
    assert_eq!(at(Class::Report), Some((10, 86_400)));
    assert_eq!(at(Class::Appeal), Some((3, 86_400)));
    assert_eq!(at(Class::Directory), Some((120, 60)));
    assert_eq!(at(Class::Invite), Some((50, 86_400)));
    assert_eq!((l.v4_prefix, l.v6_prefix, l.max_entries), (32, 64, 100_000));
    let m = &c.moderation;
    assert_eq!(
        (
            m.report_retention_days,
            m.appeal_retention_days,
            m.allowance_days
        ),
        (90, 30, 30)
    );

    let mut vars = required();
    vars.insert("SIGILLR_LIMIT_SIGNUP".into(), "2/60".into());
    vars.insert("SIGILLR_LIMIT_V6_PREFIX".into(), "48".into());
    let c = Config::from_map(&vars).expect("valid limits");
    assert_eq!(
        c.limits
            .limits
            .get(&Class::Signup)
            .map(|l| (l.max, l.window.as_secs())),
        Some((2, 60))
    );
    assert_eq!(c.limits.v6_prefix, 48);

    vars.insert("SIGILLR_LIMIT_SIGNUP".into(), "five an hour".into());
    vars.insert("SIGILLR_LIMIT_V4_PREFIX".into(), "33".into());
    let e = Config::from_map(&vars).unwrap_err();
    let text = e.to_string();
    assert_eq!(e.invalid.len(), 2, "{text}");
    assert!(text.contains("SIGILLR_LIMIT_SIGNUP"), "{text}");
    assert!(
        text.contains("SIGILLR_LIMIT_V4_PREFIX") && text.contains("at most 32"),
        "{text}"
    );
}

/// FTR-033: the /48 sign-up limit defaults to 50 an hour and reads `<max>/<seconds>`.
#[test]
fn wide_signup_limit_defaults_to_fifty_an_hour() {
    use sigillr_api::ratelimit::Class;
    let at = |c: &Config| {
        c.limits
            .limits
            .get(&Class::SignupWide)
            .map(|l| (l.max, l.window.as_secs()))
    };
    let c = Config::from_map(&required()).expect("defaults");
    assert_eq!(at(&c), Some((50, 3600)));
    let mut vars = required();
    vars.insert("SIGILLR_LIMIT_SIGNUP_WIDE".into(), "7/60".into());
    let c = Config::from_map(&vars).expect("valid");
    assert_eq!(at(&c), Some((7, 60)));
}

/// FTR-033: an unreadable /48 sign-up limit refuses to start and names the variable.
#[test]
fn wide_signup_limit_refused_when_unreadable() {
    let mut vars = required();
    vars.insert("SIGILLR_LIMIT_SIGNUP_WIDE".into(), "many".into());
    let e = Config::from_map(&vars).unwrap_err();
    assert!(e.to_string().contains("SIGILLR_LIMIT_SIGNUP_WIDE"), "{e}");
}

/// FTR-002: `SIGILLR_MODE` is `service` (the default) or `mirror`; `--mirror` picks the mirror;
/// any other value refuses to start (exit 78).
#[test]
fn mode_setting_refuses_unknown_value() {
    use sigillr::mirror::{MirrorMode, mode_from};
    assert_eq!(mode_from(false, None).ok(), Some(MirrorMode::Service));
    assert_eq!(
        mode_from(false, Some("service")).ok(),
        Some(MirrorMode::Service)
    );
    assert_eq!(
        mode_from(false, Some("mirror")).ok(),
        Some(MirrorMode::Mirror)
    );
    assert_eq!(mode_from(true, None).ok(), Some(MirrorMode::Mirror));
    for bad in ["replica", "Mirror", "mirror2"] {
        for flag in [false, true] {
            let err = mode_from(flag, Some(bad)).expect_err(bad);
            assert_eq!(err.exit_code(), 78, "{bad}");
            assert!(err.to_string().contains("SIGILLR_MODE"), "{err}");
        }
    }
    assert_eq!(default_text("SIGILLR_MODE"), "service");
    assert_eq!(dur(default_text("SIGILLR_MIRROR_STALE_AFTER")), dur("24h"));
    assert_eq!(
        dur(default_text("SIGILLR_MIRROR_SYNC_INTERVAL")),
        dur("15m")
    );
}

/// FEAT-046 R-1: the five organisation settings, their defaults and the refusal of 0.
#[test]
fn config_reads_org_settings() {
    use sigillr_api::ratelimit::Class;

    let c = Config::from_map(&required()).expect("defaults");
    let o = &c.orgs;
    assert_eq!(o.invite_ttl, time::Duration::days(14));
    assert_eq!(o.max_members, 1000);
    assert_eq!(o.code_ttl, time::Duration::days(14));
    assert_eq!(o.codes_per_window, 5);
    assert_eq!(o, &sigillr_account::orgs::OrgConfig::default());
    let invite = c.limits.limits.get(&Class::Invite).expect("invite class");
    assert_eq!((invite.max, invite.window.as_secs()), (50, 86_400));

    let mut vars = required();
    vars.insert("SIGILLR_ORG_INVITE_TTL_DAYS".into(), "7".into());
    vars.insert("SIGILLR_ORG_MAX_MEMBERS".into(), "20".into());
    vars.insert("SIGILLR_ORG_INVITES_PER_ORG_PER_DAY".into(), "3".into());
    vars.insert("SIGILLR_ORG_CODE_TTL_DAYS".into(), "2".into());
    vars.insert("SIGILLR_ORG_CODES_PER_IDENTITY".into(), "9".into());
    let c = Config::from_map(&vars).expect("valid org settings");
    assert_eq!(c.orgs.invite_ttl, time::Duration::days(7));
    assert_eq!(c.orgs.max_members, 20);
    assert_eq!(c.orgs.code_ttl, time::Duration::days(2));
    assert_eq!(c.orgs.codes_per_window, 9);
    let invite = c.limits.limits.get(&Class::Invite).expect("invite class");
    assert_eq!((invite.max, invite.window.as_secs()), (3, 86_400));

    for env in [
        "SIGILLR_ORG_INVITE_TTL_DAYS",
        "SIGILLR_ORG_MAX_MEMBERS",
        "SIGILLR_ORG_INVITES_PER_ORG_PER_DAY",
        "SIGILLR_ORG_CODE_TTL_DAYS",
        "SIGILLR_ORG_CODES_PER_IDENTITY",
    ] {
        let mut vars = required();
        vars.insert(env.into(), "0".into());
        let err = Config::from_map(&vars).expect_err("0 refused");
        assert!(
            err.invalid.iter().any(|(s, _)| s.env == env),
            "{env}: {err}"
        );
    }
}

/// FTR-032 R-3: the most members of an organisation may not exceed the record cap.
#[test]
fn org_max_members_above_the_cap_is_refused() {
    let mut vars = required();
    vars.insert("SIGILLR_ORG_MAX_MEMBERS".into(), "2001".into());
    let e = Config::from_map(&vars).unwrap_err();
    let text = e.to_string();
    assert!(text.contains("SIGILLR_ORG_MAX_MEMBERS"), "{text}");
    assert!(text.contains("2000"), "{text}");
    vars.insert("SIGILLR_ORG_MAX_MEMBERS".into(), "2000".into());
    Config::from_map(&vars).expect("a value at the cap starts");
    Config::from_map(&required()).expect("the default starts");
}

/// FTR-032 R-3: the most keys of an identity may not exceed the record cap.
#[test]
fn max_keys_above_the_cap_is_refused() {
    let mut vars = required();
    vars.insert("SIGILLR_MAX_KEYS_PER_IDENTITY".into(), "101".into());
    let e = Config::from_map(&vars).unwrap_err();
    let text = e.to_string();
    assert!(text.contains("SIGILLR_MAX_KEYS_PER_IDENTITY"), "{text}");
    assert!(text.contains("100"), "{text}");
    vars.insert("SIGILLR_MAX_KEYS_PER_IDENTITY".into(), "100".into());
    Config::from_map(&vars).expect("a value at the cap starts");
}

/// FTR-031 R-3: the directory probation defaults to 7 days, is read, and `0s` turns it off.
#[test]
fn probation_defaults_to_seven_days() {
    let probation = |vars: &BTreeMap<String, String>| {
        Config::from_map(vars).expect("valid").directory.probation
    };
    assert_eq!(
        probation(&required()),
        std::time::Duration::from_secs(7 * 86_400)
    );
    let mut vars = required();
    vars.insert("SIGILLR_DIRECTORY_PROBATION".into(), "36h".into());
    assert_eq!(probation(&vars), std::time::Duration::from_secs(36 * 3600));
    vars.insert("SIGILLR_DIRECTORY_PROBATION".into(), "0s".into());
    assert_eq!(probation(&vars), std::time::Duration::ZERO);
}

/// FTR-031 R-3: an unreadable probation refuses to start and names the variable.
#[test]
fn probation_refused_when_unreadable() {
    let mut vars = required();
    vars.insert("SIGILLR_DIRECTORY_PROBATION".into(), "soon".into());
    let e = Config::from_map(&vars).unwrap_err();
    assert!(e.to_string().contains("SIGILLR_DIRECTORY_PROBATION"), "{e}");
}

/// FEAT-047 R-1: the directory's page sizes default to 50 and 100, are read, and refuse 0.
#[test]
fn directory_settings_defaults() {
    let c = Config::from_map(&required()).expect("defaults");
    assert_eq!(c.directory.page_size, 50);
    assert_eq!(c.directory.max_page_size, 100);
    assert_eq!(
        c.directory,
        sigillr_api::directory::DirectoryConfig {
            probation: std::time::Duration::from_secs(7 * 86_400),
            ..sigillr_api::directory::DirectoryConfig::default()
        }
    );

    let mut vars = required();
    vars.insert("SIGILLR_DIRECTORY_PAGE_SIZE".into(), "20".into());
    vars.insert("SIGILLR_DIRECTORY_MAX_PAGE_SIZE".into(), "40".into());
    let c = Config::from_map(&vars).expect("valid directory settings");
    assert_eq!((c.directory.page_size, c.directory.max_page_size), (20, 40));

    for env in [
        "SIGILLR_DIRECTORY_PAGE_SIZE",
        "SIGILLR_DIRECTORY_MAX_PAGE_SIZE",
    ] {
        let mut vars = required();
        vars.insert(env.into(), "0".into());
        let err = Config::from_map(&vars).expect_err("0 refused");
        assert!(
            err.invalid.iter().any(|(s, _)| s.env == env),
            "{env}: {err}"
        );
    }
}

/// FTR-030 R-3: the domain-proof settings default to 24 h, 7 days, 90 days and no private
/// addresses; an unreadable value or 0 fails the start naming it; a life not longer than the
/// grace window plus the re-check interval is refused.
#[test]
fn domain_proof_settings_have_defaults() {
    let c = Config::from_map(&required()).expect("defaults");
    let d = &c.domain_proof;
    assert_eq!(d.recheck, time::Duration::hours(24));
    assert_eq!(d.grace, time::Duration::days(7));
    assert_eq!(d.life, time::Duration::days(90));
    assert_eq!(
        d,
        &sigillr_account::domain_proof::DomainProofConfig::default()
    );
    assert!(!c.domain_check.allow_private);

    let mut vars = required();
    vars.insert("SIGILLR_DOMAIN_PROOF_RECHECK".into(), "12h".into());
    vars.insert("SIGILLR_DOMAIN_PROOF_GRACE".into(), "3d".into());
    vars.insert("SIGILLR_DOMAIN_PROOF_LIFE".into(), "30d".into());
    vars.insert(
        "SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES".into(),
        "true".into(),
    );
    let c = Config::from_map(&vars).expect("valid domain-proof settings");
    assert_eq!(c.domain_proof.recheck, time::Duration::hours(12));
    assert_eq!(c.domain_proof.grace, time::Duration::days(3));
    assert_eq!(c.domain_proof.life, time::Duration::days(30));
    assert!(c.domain_check.allow_private);

    for (env, bad) in [
        ("SIGILLR_DOMAIN_PROOF_RECHECK", "0s"),
        ("SIGILLR_DOMAIN_PROOF_GRACE", "0s"),
        ("SIGILLR_DOMAIN_PROOF_LIFE", "soon"),
        ("SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES", "maybe"),
    ] {
        let mut vars = required();
        vars.insert(env.into(), bad.into());
        let err = Config::from_map(&vars).expect_err("refused");
        assert!(
            err.invalid.iter().any(|(s, _)| s.env == env),
            "{env}: {err}"
        );
    }

    let mut vars = required();
    vars.insert("SIGILLR_DOMAIN_PROOF_GRACE".into(), "60d".into());
    vars.insert("SIGILLR_DOMAIN_PROOF_LIFE".into(), "61d".into());
    let err = Config::from_map(&vars).expect_err("life too short");
    let (s, why) = err
        .invalid
        .iter()
        .find(|(s, _)| s.env == "SIGILLR_DOMAIN_PROOF_LIFE")
        .expect("life refused");
    assert_eq!(s.env, "SIGILLR_DOMAIN_PROOF_LIFE");
    assert!(
        why.contains("SIGILLR_DOMAIN_PROOF_GRACE") && why.contains("SIGILLR_DOMAIN_PROOF_RECHECK"),
        "{why}"
    );
}
