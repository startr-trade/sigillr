//! `TestServer`: the binary's own `Service::start` and `serve::run` on an ephemeral port, in two-
//! host mode (`sigillr.test` and `login.sigillr.test`, both resolved by the client to the port),
//! over a temporary registry, a PostgreSQL database from the shared fixture and a fixed clock.
//! CA revocation answers come from an in-process [`FixtureFetch`] (FEAT-017), never the
//! network; it serves nothing until a test tells it to, so CA-issued certificates are unknown.
//!
//! The harness stands in for `registry init` (DEF-008): before the service starts, it migrates
//! the private store and records the new registry's root as the first verified head, with no
//! pending audit event. [`Setup`] lets a test start servers on a volume and databases it keeps.

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use sigillr::config::Config;
use sigillr::service::Service;
use sigillr_account::ca_revocation::SWEEP_JOB;
use sigillr_account::{JobError, Scheduler, sweep_job};
use sigillr_model::{CommitId, Fingerprint, FixedClock, UserId};
use sigillr_pki::revocation::fetch::FixtureFetch;
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{TEST_ORIGIN, TempRegistry};
use time::OffsetDateTime;
use time::macros::datetime;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::TestCa;
use super::client::{CERT_HOST, CertClient};

/// The form-token key every test server uses: 32 bytes of 7.
pub const CSRF_KEY: [u8; 32] = [7; 32];

/// The sealing key every test server uses: 32 bytes of 9 (FEAT-018).
pub const SEAL_KEY: [u8; 32] = [9; 32];

/// Where the fixed clock starts: inside the validity of every ten-year fixture.
pub const START: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

/// How a test server differs from the default.
#[derive(Default)]
pub struct Options {
    /// `SIGILLR_ACCEPTED_ISSUERS`; `None`: self-signed only.
    pub accepted_issuers: Option<PathBuf>,
    /// Where the clock starts; `None`: [`START`].
    pub start: Option<OffsetDateTime>,
    /// The recorders the service runs with; `None`: no-op.
    pub metrics: Option<sigillr_telemetry::Metrics>,
    /// The audit sink (FTR-001); `None`: from the configuration (the tracing sink here).
    pub audit: Option<Arc<dyn sigillr_model::AuditSink>>,
    /// The full-rehash schedule (DEF-007); `None`: the service's constants.
    pub rehash: Option<sigillr::service::RehashSchedule>,
    /// `SIGILLR_PUBLIC_ROOTS_FILE` (FTR-012); `None`: the built-in bundle.
    pub public_roots_file: Option<PathBuf>,
    /// `SIGILLR_PUBLIC_ROOTS` (FTR-012); `None`: the default (on).
    pub public_roots: Option<bool>,
    /// Skip the harness's first record of the registry head (DEF-008): the private store then
    /// records nothing, as for a registry made by `Registry::init` alone.
    pub unrecorded: bool,
    /// The rate limiter's monotonic clock (FEAT-048); `None`: `Instant::now`.
    pub monotonic: Option<Arc<dyn sigillr_api::ratelimit::MonotonicClock>>,
}

/// What servers are started from: the settings, the temporary registry (kept alive here; its
/// lock is not held) and the test database the index and the private store share.
pub struct Setup {
    /// The settings every server of this setup starts with.
    pub vars: BTreeMap<String, String>,
    registry: TempRegistry,
    db: Arc<TestDb>,
}

impl Setup {
    /// A new temporary registry (initialised, then closed), a test database, and the default
    /// settings over them.
    pub fn new() -> Setup {
        sigillr_pki::provider::install_default_provider();
        let mut registry = TempRegistry::new();
        registry.close();
        let db = Arc::new(TestDb::new());
        let vars = default_vars(&registry, &db);
        Setup { vars, registry, db }
    }

    /// The registry volume the settings name.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(&self.vars["SIGILLR_REGISTRY_PATH"])
    }

    /// The temporary registry's root commit.
    pub fn root(&self) -> CommitId {
        self.registry.root()
    }

    /// The temporary directory the registry lives in (for scratch volumes).
    pub fn dir(&self) -> &Path {
        self.registry.dir()
    }

    /// The test database.
    pub fn db(&self) -> &TestDb {
        &self.db
    }

    /// Sets one setting.
    pub fn set(&mut self, var: &str, value: impl Into<String>) {
        self.vars.insert(var.to_owned(), value.into());
    }

    /// Registers `n` identities directly in the registry before any server starts (testkit's
    /// `register_n`): a registry written without the lifecycle policy (FTR-022). Returns the head.
    pub fn register_n(&mut self, n: usize, now: OffsetDateTime) -> CommitId {
        self.registry.reopen().expect("reopen");
        sigillr_testkit::fixtures::register_n(self.registry.registry(), n, now);
        let head = self.registry.registry().head();
        self.registry.close();
        head
    }

    /// The private store the settings name, connected and migrated.
    pub async fn private(&self) -> sigillr_private::PrivateStore {
        private_store(&self.vars["SIGILLR_PRIVATE_DATABASE_URL"]).await
    }

    /// Records `head` as the first verified head, with no pending event (`registry init`'s
    /// record, without its audit event).
    pub async fn record(&self, head: CommitId) {
        self.private()
            .await
            .registry_head()
            .record_first(TEST_ORIGIN, head, None)
            .await
            .expect("record the first head");
    }

    /// A server started from these settings with `opts`; `Err` is the start error.
    pub async fn start(&self, opts: Options) -> Result<TestServer, sigillr::service::StartError> {
        launch(self.vars.clone(), opts, Arc::clone(&self.db), None).await
    }
}

impl Default for Setup {
    fn default() -> Self {
        Setup::new()
    }
}

/// The private store at `url`, connected and migrated.
pub async fn private_store(url: &str) -> sigillr_private::PrivateStore {
    let p = sigillr_private::PrivateStore::connect(sigillr_private::PrivateConfig::new(
        secrecy::SecretString::from(url.to_owned()),
        sigillr_pg::DbTls::Off,
    ))
    .await
    .expect("connect the private store");
    p.migrate().await.expect("migrate the private store");
    p
}

fn default_vars(registry: &TempRegistry, db: &TestDb) -> BTreeMap<String, String> {
    let fixture = |f: &str| TestCa::path(f).to_str().expect("utf-8").to_owned();
    [
        (
            "SIGILLR_REGISTRY_PATH",
            registry.path().to_str().expect("utf-8").to_owned(),
        ),
        (
            "SIGILLR_REGISTRY_SIGNING_KEY_FILE",
            registry
                .signing_key_path()
                .to_str()
                .expect("utf-8")
                .to_owned(),
        ),
        ("SIGILLR_INDEX_DATABASE_URL", db.url().to_owned()),
        ("SIGILLR_PRIVATE_DATABASE_URL", db.url().to_owned()),
        ("SIGILLR_PUBLIC_ORIGIN", TEST_ORIGIN.to_owned()),
        ("SIGILLR_CERT_ORIGIN", format!("https://{CERT_HOST}")),
        ("SIGILLR_LISTEN", "127.0.0.1:0".to_owned()),
        ("SIGILLR_TLS_CERT_FILE", fixture("server_public.chain.pem")),
        (
            "SIGILLR_TLS_KEY_FILE",
            fixture("server_public.test-key.pem"),
        ),
        (
            "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE",
            fixture("server_login.chain.pem"),
        ),
        (
            "SIGILLR_CERT_ORIGIN_TLS_KEY_FILE",
            fixture("server_login.test-key.pem"),
        ),
        ("SIGILLR_CSRF_KEY", data_encoding::BASE64.encode(&CSRF_KEY)),
        ("SIGILLR_SEAL_KEY", data_encoding::BASE64.encode(&SEAL_KEY)),
        // FEAT-048: every test client is 127.0.0.1, so the rate limits are out of the way
        // unless a test sets its own.
        ("SIGILLR_LIMIT_SIGNUP", "1000000/3600".to_owned()),
        ("SIGILLR_LIMIT_REPORT", "1000000/3600".to_owned()),
        ("SIGILLR_LIMIT_APPEAL", "1000000/3600".to_owned()),
        ("SIGILLR_LIMIT_DIRECTORY", "1000000/3600".to_owned()),
        // FTR-031: no directory probation unless a test sets its own.
        ("SIGILLR_DIRECTORY_PROBATION", "0s".to_owned()),
        // FTR-022: a sign-up is published by the next login, at once.
        ("SIGILLR_PROVISIONAL_CONFIRM_AFTER", "0s".to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

/// Starts the service and the server over `vars`.
async fn launch(
    vars: BTreeMap<String, String>,
    opts: Options,
    db: Arc<TestDb>,
    registry: Option<TempRegistry>,
) -> Result<TestServer, sigillr::service::StartError> {
    let config = Config::from_map(&vars).expect("test configuration");
    let clock = FixedClock::new(opts.start.unwrap_or(START));
    let fetch = FixtureFetch::new();
    let mut start = sigillr::service::StartOptions::default();
    start.clock = Some(clock.clone());
    start.fetch = Some(fetch.clone());
    start.metrics = opts.metrics.clone();
    start.audit = opts.audit.clone();
    start.rehash = opts.rehash;
    start.monotonic = opts.monotonic.clone();
    let service = Service::start_with(config, start).await?;
    service
        .private
        .migrate()
        .await
        .expect("private store migrated");

    let listener = sigillr::serve::bind(&service.config).await.expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (stop, stopped) = oneshot::channel::<()>();
    let running = service.clone();
    let task = tokio::spawn(async move {
        sigillr::serve::run(&running, listener, async {
            let _ = stopped.await;
        })
        .await
        .expect("server runs");
    });
    Ok(TestServer {
        service,
        clock,
        fetch,
        addr,
        stop: Some(stop),
        task: Some(task),
        registry_path: PathBuf::from(&vars["SIGILLR_REGISTRY_PATH"]),
        vars,
        _registry: registry,
        _db: db,
    })
}

/// A running server.
pub struct TestServer {
    /// The composed service the server runs on.
    pub service: Service,
    /// The service's clock.
    pub clock: Arc<FixedClock>,
    /// The CA revocation fetcher the service asks (FEAT-017).
    pub fetch: Arc<FixtureFetch>,
    /// The address the server listens on.
    pub addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    registry_path: PathBuf,
    vars: BTreeMap<String, String>,
    _registry: Option<TempRegistry>,
    _db: Arc<TestDb>,
}

impl TestServer {
    /// A server with the default options.
    pub async fn start() -> TestServer {
        TestServer::start_with(Options::default()).await
    }

    /// A server with `opts`.
    pub async fn start_with(opts: Options) -> TestServer {
        TestServer::start_with_env::<&str>(opts, &[]).await
    }

    /// A server with `opts` and further settings `env`, `(variable, value)`, set over the
    /// defaults (FEAT-018; the Transit engine, FEAT-032).
    pub async fn start_with_env<V: AsRef<str>>(opts: Options, env: &[(&str, V)]) -> TestServer {
        let Setup {
            mut vars,
            registry,
            db,
        } = Setup::new();
        if let Some(path) = &opts.accepted_issuers {
            vars.insert(
                "SIGILLR_ACCEPTED_ISSUERS".into(),
                path.to_str().expect("utf-8").into(),
            );
        }
        if let Some(path) = &opts.public_roots_file {
            vars.insert(
                "SIGILLR_PUBLIC_ROOTS_FILE".into(),
                path.to_str().expect("utf-8").into(),
            );
        }
        if let Some(on) = opts.public_roots {
            vars.insert("SIGILLR_PUBLIC_ROOTS".into(), on.to_string());
        }
        vars.extend(
            env.iter()
                .map(|(k, v)| ((*k).to_owned(), v.as_ref().to_owned())),
        );
        if !opts.unrecorded {
            private_store(&vars["SIGILLR_PRIVATE_DATABASE_URL"])
                .await
                .registry_head()
                .record_first(TEST_ORIGIN, registry.root(), None)
                .await
                .expect("record the first head");
        }
        launch(vars, opts, db, Some(registry))
            .await
            .expect("service starts")
    }

    /// Starts another server with this server's settings, over the registry volume at `path`
    /// (a copy: this server keeps the lock on its own) and with `env` set over them; the index
    /// and the private store are this server's unless `env` names others. `Err` is the start
    /// error (DEF-008).
    pub async fn start_over(
        &self,
        path: &Path,
        opts: Options,
        env: &[(&str, String)],
    ) -> Result<TestServer, sigillr::service::StartError> {
        let mut vars = self.vars.clone();
        vars.insert(
            "SIGILLR_REGISTRY_PATH".into(),
            path.to_str().expect("utf-8").into(),
        );
        vars.extend(env.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
        launch(vars, opts, Arc::clone(&self._db), None).await
    }

    /// The settings this server started with.
    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }

    /// Starts a second service over a copy of this server's registry volume (the copy holds no
    /// writer's lock) and a fresh, empty index, with the same settings otherwise (DEF-007).
    /// `Err` is the start error as the binary prints it; a service that does start is dropped.
    pub async fn start_on_copy(&self) -> Result<(), String> {
        fn copy_dir(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).expect("mkdir");
            for e in std::fs::read_dir(from).expect("read dir") {
                let e = e.expect("entry");
                let dest = to.join(e.file_name());
                if e.file_type().expect("type").is_dir() {
                    copy_dir(&e.path(), &dest);
                } else {
                    std::fs::copy(e.path(), &dest).expect("copy");
                }
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = dir.path().join("registry.git");
        copy_dir(&self.registry_path, &copy);
        let db = TestDb::new();
        let mut vars = self.vars.clone();
        vars.insert(
            "SIGILLR_REGISTRY_PATH".into(),
            copy.to_str().expect("utf-8").into(),
        );
        vars.insert("SIGILLR_INDEX_DATABASE_URL".into(), db.url().to_owned());
        vars.insert("SIGILLR_PRIVATE_DATABASE_URL".into(), db.url().to_owned());
        // the copy's private store records what this server's does (DEF-008)
        if let Some(r) = self
            .service
            .private
            .registry_head()
            .get()
            .await
            .expect("read the recorded head")
        {
            private_store(db.url())
                .await
                .registry_head()
                .record_first(&r.origin, r.head, None)
                .await
                .expect("record the head on the copy");
        }
        let config = Config::from_map(&vars).expect("test configuration");
        let mut start = sigillr::service::StartOptions::default();
        start.clock = Some(self.clock.clone());
        start.fetch = Some(self.fetch.clone());
        match Service::start_with(config, start).await {
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// A client of the public host (FEAT-018).
    pub fn public(&self) -> super::PublicClient {
        super::PublicClient::new(self.addr)
    }

    /// The test database (shared by the index and the private store).
    pub fn db(&self) -> &TestDb {
        &self._db
    }

    /// A client presenting fixture `identity`, or no certificate.
    pub fn client(&self, identity: Option<&str>) -> CertClient {
        CertClient::new(self.addr, identity)
    }

    /// A client presenting fixture `identity` (or none), connecting from `source` (FEAT-048).
    pub fn client_from(&self, identity: Option<&str>, source: std::net::IpAddr) -> CertClient {
        CertClient::from_source(self.addr, identity, source)
    }

    /// Runs the CA revocation sweep once, as `sigillr jobs run ca-revocation-sweep` does.
    pub async fn run_sweep(&self) -> Result<(), JobError> {
        let mut jobs = Scheduler::new(
            self.service.private.clone(),
            Arc::clone(&self.service.clock),
        );
        jobs.add(sweep_job(
            Arc::clone(&self.service.account),
            self.service.config.revocation.sweep_interval,
        ));
        jobs.run_once(SWEEP_JOB).await
    }

    /// Runs the recovery finaliser once, as its scheduler tick does (FEAT-033).
    pub async fn run_finaliser(&self) -> Result<(), JobError> {
        let mut jobs = Scheduler::new(
            self.service.private.clone(),
            Arc::clone(&self.service.clock),
        );
        jobs.add(sigillr_account::finaliser_job(
            Arc::clone(&self.service.account),
            self.service.config.recovery.finaliser_interval,
        ));
        jobs.run_once(sigillr_account::recovery::FINALISER_JOB)
            .await
    }

    /// Runs the disable completion once, as its scheduler tick does (FEAT-036).
    pub async fn run_disable_completion(&self) -> Result<(), JobError> {
        let mut jobs = Scheduler::new(
            self.service.private.clone(),
            Arc::clone(&self.service.clock),
        );
        jobs.add(sigillr_account::disable::completion_job(
            Arc::clone(&self.service.account),
            self.service.config.disable.finaliser_interval,
        ));
        jobs.run_once(sigillr_account::disable::DISABLE_JOB).await
    }

    /// Runs the park job once, as its scheduler tick does (FTR-022).
    pub async fn run_identity_park(&self) -> Result<(), JobError> {
        let mut jobs = Scheduler::new(
            self.service.private.clone(),
            Arc::clone(&self.service.clock),
        );
        jobs.add(sigillr_account::park::park_job(Arc::clone(
            &self.service.account,
        )));
        jobs.run_once(sigillr_account::park::PARK_JOB).await
    }

    /// Runs the provisional purge once, as its scheduler tick does (FTR-022).
    pub async fn run_provisional_purge(&self) -> Result<(), JobError> {
        let mut jobs = Scheduler::new(
            self.service.private.clone(),
            Arc::clone(&self.service.clock),
        );
        jobs.add(sigillr_account::provisional::purge_job(Arc::clone(
            &self.service.account,
        )));
        jobs.run_once(sigillr_account::provisional::PURGE_JOB).await
    }

    /// Runs the key-revocation resume job once, as its scheduler tick does (FEAT-030).
    pub async fn run_key_revocation_resume(&self) -> Result<(), JobError> {
        let mut jobs = Scheduler::new(
            self.service.private.clone(),
            Arc::clone(&self.service.clock),
        );
        jobs.add(sigillr_account::key_revocation::resume_job(Arc::clone(
            &self.service.account,
        )));
        jobs.run_once(sigillr_account::key_revocation::RESUME_JOB)
            .await
    }

    /// The registry's head commit.
    pub fn head(&self) -> CommitId {
        self.service.registry.head()
    }

    /// The bare registry repository.
    pub fn repo(&self) -> &Path {
        &self.registry_path
    }

    /// The bytes of `path` at the registry's head.
    pub fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.service
            .registry
            .reader()
            .snapshot(self.head())
            .expect("snapshot")
            .read(path)
            .expect("read")
    }

    /// Who `fp` is bound to at the registry's head.
    pub fn owner_of(&self, fp: &Fingerprint) -> Option<UserId> {
        self.service
            .registry
            .reader()
            .snapshot(self.head())
            .expect("snapshot")
            .owner_of(fp)
            .expect("owner_of")
    }

    /// The paths the head commit changed.
    pub fn changed_by_head(&self) -> Vec<String> {
        let head = self.head().to_string();
        let out = self.git(&["diff-tree", "--no-commit-id", "--name-only", "-r", &head]);
        out.lines().map(str::to_owned).collect()
    }

    /// The files at the head that contain `needle`.
    pub fn files_containing(&self, needle: &str) -> Vec<String> {
        let head = self.head().to_string();
        let out = run_tool(
            Command::new("git")
                .arg("-C")
                .arg(&self.registry_path)
                .args(["grep", "-l", "-F", "-i", "-e", needle, &head]),
            TOOL_TIMEOUT,
        )
        .expect("git grep");
        // exit 1: no match
        assert!(
            out.status.code() == Some(0) || out.status.code() == Some(1),
            "git grep: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Every blob of every commit in the registry's history.
    pub fn history_blobs(&self) -> Vec<Vec<u8>> {
        let objects = self.git(&["rev-list", "--all", "--objects"]);
        objects
            .lines()
            .filter_map(|l| l.split(' ').next())
            .filter(|id| self.git(&["cat-file", "-t", id]).trim() == "blob")
            .map(|id| {
                run_tool(
                    Command::new("git")
                        .arg("-C")
                        .arg(&self.registry_path)
                        .args(["cat-file", "blob", id]),
                    TOOL_TIMEOUT,
                )
                .expect("git cat-file")
                .stdout
            })
            .collect()
    }

    fn git(&self, args: &[&str]) -> String {
        let out = run_tool(
            Command::new("git")
                .arg("-C")
                .arg(&self.registry_path)
                .args(args),
            TOOL_TIMEOUT,
        )
        .expect("git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A form token for `identity`'s session, as the server would issue it now.
    pub fn csrf_token(&self, identity: &str, form: &'static str) -> String {
        sigillr_web::csrf::issue(
            &sigillr_web::CsrfKey::new(CSRF_KEY),
            &TestCa::session(identity),
            form,
            self.service.clock.now(),
        )
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
