//! The instance document (FTR-006), built from the running configuration: the one function both
//! the route (through [`FileInstanceSource`]) and `sigillr instance` use, so their bytes are equal.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sigillr_api::instance::{
    HostPins, InstanceDocument, InstanceError, InstanceSource, SigningKey, TlsPins,
};

use crate::config::{Config, parse};

/// How long a built document is served before it is rebuilt: the listener's own reload period.
pub const INSTANCE_TTL: Duration = Duration::from_secs(60);

fn pin(path: &Path, setting: &'static str) -> Result<String, InstanceError> {
    let pem = std::fs::read(path).map_err(|_| InstanceError::setting(setting))?;
    sigillr_pki::tls_pin(&pem).map_err(|_| InstanceError::setting(setting))
}

fn next_pin(path: Option<&Path>, setting: &'static str) -> Result<Vec<String>, InstanceError> {
    path.map(|p| pin(p, setting)).into_iter().collect()
}

/// The instance document of `config`: reads the TLS certificate files (current and next) and the
/// registry's signing key files. The private key is read only to derive the public one.
pub fn build(config: &Config) -> Result<InstanceDocument, InstanceError> {
    let origin = parse::origin_text(&config.public_origin);
    let web = &config.web;
    let public_host = HostPins {
        current: vec![pin(&web.tls.cert_file, "SIGILLR_TLS_CERT_FILE")?],
        next: next_pin(web.tls_next.as_deref(), "SIGILLR_TLS_NEXT_CERT_FILE")?,
    };
    let certificate_host = web.cert_origin.as_ref().map(parse::origin_text);
    let certificate_pins = match &certificate_host {
        None => None,
        Some(_) => {
            let files = web
                .cert_origin_tls
                .as_ref()
                .ok_or(InstanceError::setting("SIGILLR_CERT_ORIGIN_TLS_CERT_FILE"))?;
            Some(HostPins {
                current: vec![pin(&files.cert_file, "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE")?],
                next: next_pin(
                    web.cert_origin_tls_next.as_deref(),
                    "SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE",
                )?,
            })
        }
    };
    let registry = &config.registry;
    // The service key alone first, so a failure names the right setting.
    let mut signers = sigillr_store::published_signers(&registry.signing_key, None)
        .map_err(|_| InstanceError::setting("SIGILLR_REGISTRY_SIGNING_KEY_FILE"))?;
    if let Some(extra) = &registry.extra_signers {
        signers = sigillr_store::published_signers(&registry.signing_key, Some(extra))
            .map_err(|_| InstanceError::setting("SIGILLR_REGISTRY_EXTRA_SIGNERS_FILE"))?;
    }
    Ok(InstanceDocument {
        format: 1,
        name: origin.clone(),
        oidc_issuer: origin.clone(),
        registry_clone_url: format!("{origin}/registry.git"),
        origin,
        certificate_host,
        tls_pins: TlsPins {
            public_host,
            certificate_host: certificate_pins,
        },
        registry_signing_keys: signers.into_iter().map(SigningKey::from).collect(),
    })
}

#[derive(Default)]
struct Cached {
    /// The last good document and when it was built.
    good: Option<(Instant, Arc<InstanceDocument>)>,
    /// When rebuilds started failing while a good document was cached.
    failing_since: Option<Instant>,
    /// When a failed rebuild was last logged.
    warned: Option<Instant>,
}

/// The served document: rebuilt from the files when the cached one is older than the ttl. When a
/// rebuild fails, the last good document is kept for at most one more ttl, then the source
/// answers [`InstanceError`] until a rebuild succeeds.
pub struct FileInstanceSource {
    config: Arc<Config>,
    ttl: Duration,
    cache: Mutex<Cached>,
}

impl FileInstanceSource {
    /// A source over `config` that rebuilds at most once a minute.
    pub fn new(config: Arc<Config>) -> FileInstanceSource {
        FileInstanceSource::with_ttl(config, INSTANCE_TTL)
    }

    /// A source with another ttl (tests).
    pub fn with_ttl(config: Arc<Config>, ttl: Duration) -> FileInstanceSource {
        FileInstanceSource {
            config,
            ttl,
            cache: Mutex::new(Cached::default()),
        }
    }
}

impl InstanceSource for FileInstanceSource {
    fn document(&self) -> Result<Arc<InstanceDocument>, InstanceError> {
        let mut c = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if let Some((at, doc)) = &c.good
            && now.duration_since(*at) < self.ttl
        {
            return Ok(doc.clone());
        }
        match build(&self.config) {
            Ok(doc) => {
                let doc = Arc::new(doc);
                c.good = Some((now, doc.clone()));
                c.failing_since = None;
                Ok(doc)
            }
            Err(e) => {
                if c.warned
                    .is_none_or(|w| now.duration_since(w) >= INSTANCE_TTL)
                {
                    c.warned = Some(now);
                    tracing::warn!(
                        setting = e.setting_name().unwrap_or("-"),
                        "the instance document cannot be rebuilt"
                    );
                }
                let Some((_, doc)) = c.good.clone() else {
                    return Err(e);
                };
                let since = *c.failing_since.get_or_insert(now);
                if since == now || now.duration_since(since) < self.ttl {
                    Ok(doc)
                } else {
                    c.good = None;
                    c.failing_since = None;
                    Err(e)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;

    /// `openssl x509 -in pin_a.cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
    /// openssl dgst -sha256 -binary | base64`, and the same for `pin_b.cert.pem`.
    const PIN_A: &str = "sha256//kQ0Dg2NlQ1BqgjWl/9HCtS99SPp2edqtyzC4nHPz1OM=";
    const PIN_B: &str = "sha256//EuRJqysZkQ2eFqBiqvs4qZA1vhdR59e8yPJ50XByH/U=";

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../sigillr-client/tests/all/fixtures")
            .join(name)
    }

    struct Env {
        dir: tempfile::TempDir,
        vars: BTreeMap<String, String>,
    }

    impl Env {
        /// The required settings, with the public host's certificate a copy of fixture A.
        fn new() -> Env {
            let dir = tempfile::tempdir().expect("temp dir");
            let key = dir.path().join("service_ed25519");
            sigillr_testkit::write_ed25519_key(&key);
            let cert = dir.path().join("tls.crt");
            std::fs::copy(fixture("pin_a.cert.pem"), &cert).expect("copy");
            let csrf = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
            let vars = [
                ("SIGILLR_REGISTRY_PATH", "/var/lib/sigillr/registry.git"),
                ("SIGILLR_REGISTRY_SIGNING_KEY_FILE", key.to_str().unwrap()),
                ("SIGILLR_INDEX_DATABASE_URL", "postgres://u:p@db/index"),
                ("SIGILLR_PRIVATE_DATABASE_URL", "postgres://u:p@db/private"),
                ("SIGILLR_PUBLIC_ORIGIN", "https://sigillr.example/"),
                ("SIGILLR_TLS_CERT_FILE", cert.to_str().unwrap()),
                ("SIGILLR_TLS_KEY_FILE", "/run/secrets/tls/tls.key"),
                ("SIGILLR_CSRF_KEY", csrf),
                ("SIGILLR_SEAL_KEY", csrf),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
            Env { dir, vars }
        }

        fn set(&mut self, k: &str, v: &Path) {
            self.vars
                .insert(k.to_owned(), v.to_str().unwrap().to_owned());
        }

        fn config(&self) -> Result<Config, crate::config::ConfigError> {
            Config::from_map(&self.vars)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }
    }

    #[test]
    fn instance_document_lists_next_key_pin() {
        let mut env = Env::new();
        let doc = build(&env.config().expect("config")).expect("document");
        assert_eq!(doc.tls_pins.public_host.current, [PIN_A]);
        assert!(doc.tls_pins.public_host.next.is_empty());
        assert_eq!(doc.origin, "https://sigillr.example");
        assert_eq!(doc.name, doc.origin);
        assert_eq!(doc.oidc_issuer, doc.origin);
        assert_eq!(
            doc.registry_clone_url,
            "https://sigillr.example/registry.git"
        );
        assert_eq!(doc.certificate_host, None);
        assert_eq!(doc.tls_pins.certificate_host, None);
        assert_eq!(doc.registry_signing_keys.len(), 1);

        env.set("SIGILLR_TLS_NEXT_CERT_FILE", &fixture("pin_b.cert.pem"));
        let doc = build(&env.config().expect("config")).expect("document");
        assert_eq!(doc.tls_pins.public_host.current, [PIN_A]);
        assert_eq!(doc.tls_pins.public_host.next, [PIN_B]);

        // The certificate host's next certificate, with no certificate host: refused.
        let mut env = Env::new();
        env.set(
            "SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE",
            &fixture("pin_b.cert.pem"),
        );
        let err = env.config().expect_err("refused");
        assert!(err.to_string().contains("SIGILLR_CERT_ORIGIN"), "{err}");

        // With a certificate host, its pins are listed too.
        env.vars.insert(
            "SIGILLR_CERT_ORIGIN".into(),
            "https://login.sigillr.example".into(),
        );
        env.set(
            "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE",
            &fixture("pin_a.cert.pem"),
        );
        env.set("SIGILLR_CERT_ORIGIN_TLS_KEY_FILE", Path::new("/k"));
        let doc = build(&env.config().expect("config")).expect("document");
        assert_eq!(
            doc.certificate_host.as_deref(),
            Some("https://login.sigillr.example")
        );
        let host = doc
            .tls_pins
            .certificate_host
            .expect("certificate host pins");
        assert_eq!(host.current, [PIN_A]);
        assert_eq!(host.next, [PIN_B]);

        // A next certificate that is not one: the document is unavailable, naming the setting.
        let junk = env.path("junk.pem");
        std::fs::write(&junk, "not a certificate").unwrap();
        env.set("SIGILLR_TLS_NEXT_CERT_FILE", &junk);
        let err = build(&env.config().expect("config")).expect_err("unavailable");
        assert_eq!(err.setting_name(), Some("SIGILLR_TLS_NEXT_CERT_FILE"));
        assert!(!err.to_string().contains("junk"));
    }

    #[test]
    fn instance_document_follows_certificate_file_change() {
        let env = Env::new();
        let cert = env.path("tls.crt");
        let source = FileInstanceSource::with_ttl(Arc::new(env.config().unwrap()), Duration::ZERO);
        let first = source.document().expect("document");
        assert_eq!(first.tls_pins.public_host.current, [PIN_A]);

        std::fs::copy(fixture("pin_b.cert.pem"), &cert).unwrap();
        let second = source.document().expect("document");
        assert_eq!(second.tls_pins.public_host.current, [PIN_B]);

        // A corrupt file after a good one: the last good document once, then an error.
        std::fs::write(&cert, "-----BEGIN CERTIFICATE-----\nhalf").unwrap();
        let kept = source.document().expect("the last good document");
        assert_eq!(kept, second);
        std::thread::sleep(Duration::from_millis(2));
        let err = source.document().expect_err("unavailable");
        assert_eq!(err.setting_name(), Some("SIGILLR_TLS_CERT_FILE"));

        // Fixed again: served again.
        std::fs::copy(fixture("pin_a.cert.pem"), &cert).unwrap();
        assert_eq!(
            source
                .document()
                .expect("document")
                .tls_pins
                .public_host
                .current,
            [PIN_A]
        );

        // Within the ttl the cached document is served without reading the files.
        let cached = FileInstanceSource::with_ttl(Arc::new(env.config().unwrap()), INSTANCE_TTL);
        let a = cached.document().expect("document");
        std::fs::write(&cert, "gone").unwrap();
        assert_eq!(cached.document().expect("cached"), a);
    }
}
