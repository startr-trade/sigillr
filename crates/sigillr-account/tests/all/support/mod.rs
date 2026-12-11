//! Account dependencies over a temporary registry and a PostgreSQL test database (index and
//! private store in one database, their own schemas).

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::SecretString;
use sigillr_account::{AccountConfig, AccountDeps, CheckedCert, LoginCheck, NoCaChecks};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{FixedClock, MemoryAuditSink};
use sigillr_pki::{PresentedChain, TrustAnchors};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::Registry;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use time::macros::datetime;

/// Inside every self-signed fixture's validity (2026-01-01 to 2036-01-01).
pub const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

pub struct Env {
    pub deps: AccountDeps,
    pub login: LoginCheck,
    pub clock: Arc<FixedClock>,
    pub tr: TempRegistry,
    _db: TestDb,
}

pub fn chain(name: &str) -> PresentedChain {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../sigillr/tests/all/fixtures/pki/{name}.cert.pem"));
    PresentedChain {
        leaf: CertificateDer::from_pem_file(path).expect("fixture"),
        intermediates: Vec::new(),
    }
}

impl Env {
    pub async fn new() -> Env {
        let mut tr = TempRegistry::new();
        tr.close();
        let registry = Arc::new(Registry::open(tr.config()).expect("open"));
        let db = TestDb::new();
        let index = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("index");
        index
            .ensure(registry.reader(), registry.head())
            .await
            .expect("ensure");
        let private =
            PrivateStore::connect(PrivateConfig::new(SecretString::from(db.url()), db.tls()))
                .await
                .expect("private");
        private.migrate().await.expect("migrate");
        let clock = FixedClock::new(NOW);
        let deps = AccountDeps {
            reader: registry.reader().clone(),
            registry,
            index: index.clone(),
            private,
            clock: clock.clone(),
            audit: Arc::new(MemoryAuditSink::new()),
            metrics: sigillr_telemetry::Metrics::noop(),
            cfg: Arc::new(AccountConfig::default()),
            sealer: Arc::new(
                sigillr_pki::LocalSealer::from_base64(
                    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                )
                .unwrap(),
            ),
            slow_hash: Arc::new(tokio::sync::Semaphore::new(1)),
            ca_checks: None,
            domain_checker: None,
            reserved_user_ids: Vec::new(),
        };
        let login = LoginCheck::new(
            index,
            Arc::new(TrustAnchors::empty()),
            Arc::new(NoCaChecks),
            clock.clone(),
        );
        Env {
            deps,
            login,
            clock,
            tr,
            _db: db,
        }
    }

    pub async fn checked(&self, name: &str) -> CheckedCert {
        self.login
            .certificate(Some(&chain(name)), None)
            .await
            .expect("certificate passes")
    }
}
