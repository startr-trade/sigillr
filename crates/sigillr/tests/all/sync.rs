//! `sigillr sync` against a loopback instance (FTR-008 R-1, R-2 and the supporting cases).

#[path = "support/forge.rs"]
mod forge;

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sigillr::sync::{SyncError, SyncOptions, state};
use sigillr_model::CommitId;
use sigillr_store::clone::{INCOMING_DIR, LocalCopy, STATE_FILE};
use sigillr_store::{AllowedSigners, Signer};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use time::OffsetDateTime;
use url::Url;

use forge::Served;

const ORIGIN: &str = sigillr_testkit::TEST_ORIGIN;

/// An upstream registry with `n` registrations, served on loopback, and the pins for it.
struct Fixture {
    tr: TempRegistry,
    served: Served,
    _pins: PathBuf,
    trusted: AllowedSigners,
    work: tempfile::TempDir,
    next: usize,
}

impl Fixture {
    async fn new(n: usize) -> Fixture {
        Fixture::with_app(n, sigillr_api::registry_git::router).await
    }

    async fn with_app(
        n: usize,
        app: impl FnOnce(sigillr_store::Reader) -> axum::Router,
    ) -> Fixture {
        let tr = TempRegistry::new();
        let now = OffsetDateTime::now_utc();
        for i in 1..=n {
            tr.registry()
                .register(register_request(i, now), now)
                .expect("register");
        }
        // a bare reader (no floor, DEF-008), as an upstream that serves whatever its volume
        // holds: the copy's own checks are what these tests prove
        let bare = sigillr_store::Reader::open(tr.path(), tr.registry().reader().trusted())
            .expect("reader");
        let served = Served::start(app(bare)).await;
        let signer = Signer::load(tr.signing_key_path()).expect("signer");
        let trusted = AllowedSigners::service(signer.public_key());
        let work = tempfile::tempdir().expect("tempdir");
        let pins = work.path().join("allowed_signers");
        std::fs::write(&pins, trusted.to_file()).expect("pins");
        Fixture {
            tr,
            served,
            _pins: pins,
            trusted,
            work,
            next: n + 1,
        }
    }

    fn add(&mut self, k: usize) {
        let now = OffsetDateTime::now_utc();
        for _ in 0..k {
            self.tr
                .registry()
                .register(register_request(self.next, now), now)
                .expect("register");
            self.next += 1;
        }
    }

    fn head(&self) -> CommitId {
        self.tr.registry().reader().head().expect("head")
    }

    fn clone_dir(&self) -> PathBuf {
        self.work.path().join("copy.git")
    }

    fn opts(&self) -> SyncOptions {
        SyncOptions {
            upstream: Url::parse(&self.served.url()).expect("url"),
            clone: self.clone_dir(),
            trusted: self.trusted.clone(),
            instance: ORIGIN.to_owned(),
            connect_to: None,
            ca_file: None,
            timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(5),
            max_bytes: 512 << 20,
            max_objects: 5_000_000,
            parallel: 8,
            full_check: false,
            full_check_every: Duration::from_secs(24 * 3600),
        }
    }

    fn service_signer(&self) -> Signer {
        Signer::load(self.tr.signing_key_path()).expect("signer")
    }
}

/// What must not move when a sync is refused.
#[derive(Debug, PartialEq)]
struct Snapshot {
    main: Option<String>,
    state: Option<Vec<u8>>,
    objects: Vec<String>,
}

fn snapshot(copy: &Path) -> Snapshot {
    Snapshot {
        main: std::fs::read_to_string(copy.join("refs/heads/main")).ok(),
        state: std::fs::read(copy.join(STATE_FILE)).ok(),
        objects: forge::files_under(&copy.join("objects")),
    }
}

fn foreign_signer(dir: &Path) -> Signer {
    let k = dir.join("foreign_key");
    sigillr_testkit::write_ed25519_key(&k);
    Signer::load(&k).expect("foreign signer")
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_fetches_and_verifies_registry() {
    let mut fx = Fixture::new(5).await;
    let first = sigillr::sync::sync(&fx.opts()).await.expect("first sync");
    assert!(first.full_clone && !first.up_to_date);
    assert_eq!(first.head, fx.head());
    assert_eq!(first.new_commits, 6, "the root and five registrations");
    let copy = LocalCopy::open_or_init(&fx.clone_dir()).expect("copy");
    assert_eq!(copy.head().expect("head"), Some(fx.head()));
    assert_eq!(
        copy.reader(&fx.trusted)
            .expect("reader")
            .verify_chain(None, fx.head())
            .expect("verifies"),
        6
    );
    let st = state::read(&fx.clone_dir())
        .expect("state")
        .expect("present");
    assert_eq!(st.head, fx.head());
    assert_eq!(st.instance, ORIGIN);
    assert_eq!(st.verified_commits, 6);
    assert!(!fx.clone_dir().join(INCOMING_DIR).exists());

    fx.add(3);
    let second = sigillr::sync::sync(&fx.opts()).await.expect("second sync");
    assert!(!second.full_clone && !second.up_to_date);
    assert_eq!(second.new_commits, 3);
    assert_eq!(second.head, fx.head());
    assert_eq!(copy.head().expect("head"), Some(fx.head()));
    let st = state::read(&fx.clone_dir())
        .expect("state")
        .expect("present");
    assert_eq!(st.verified_commits, 9, "cumulative");
    assert_eq!(st.head, fx.head());
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_unverified_or_rewritten_history() {
    let fx = Fixture::new(3).await;
    sigillr::sync::sync(&fx.opts()).await.expect("first sync");
    let good = fx.head();
    let repo = fx.tr.path().to_path_buf();
    let service = fx.service_signer();
    let foreign = foreign_signer(fx.work.path());
    let cases = [
        (
            "unsigned",
            forge::commit_on(&repo, good, None, "unsigned\n"),
        ),
        (
            "foreign",
            forge::commit_on(&repo, good, Some(&foreign), "foreign\n"),
        ),
        (
            "rewritten",
            forge::commit_on(
                &repo,
                forge::parent_of(&repo, good),
                Some(&service),
                "sibling\n",
            ),
        ),
    ];
    for (name, bad) in cases {
        let before = snapshot(&fx.clone_dir());
        forge::set_main(&repo, bad);
        let err = sigillr::sync::sync(&fx.opts())
            .await
            .expect_err("a refusal");
        assert_eq!(err.exit_code(), 3, "{name}: {err}");
        assert!(
            err.to_string().contains(&bad.to_string()),
            "{name}: the error names the commit: {err}"
        );
        assert_eq!(snapshot(&fx.clone_dir()), before, "{name}: nothing moved");
        assert!(!fx.clone_dir().join(INCOMING_DIR).exists(), "{name}");
        forge::set_main(&repo, good);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_other_instance() {
    let fx = Fixture::new(1).await;
    let mut opts = fx.opts();
    opts.instance = "https://other.test".to_owned();
    let err = sigillr::sync::sync(&opts).await.expect_err("refused");
    assert_eq!(err.exit_code(), 3, "{err}");
    assert!(err.to_string().contains(ORIGIN), "{err}");
    let copy = LocalCopy::open_or_init(&fx.clone_dir()).expect("copy");
    assert_eq!(copy.head().expect("head"), None);
    assert!(state::read(&fx.clone_dir()).expect("state").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_object_not_matching_its_id() {
    // find the id of `.sigillr/format` first, from a registry made the same way
    let target: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let t2 = target.clone();
    let fx = Fixture::with_app(2, move |reader| {
        let evil = forge::loose_blob(b"version: sigillr.registry/v1\norigin: https://evil.test\n");
        sigillr_api::registry_git::router(reader).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let t = t2.lock().expect("lock").clone();
                let evil = evil.clone();
                async move {
                    if t.as_deref() == Some(req.uri().path()) {
                        use axum::response::IntoResponse;
                        return evil.into_response();
                    }
                    next.run(req).await
                }
            },
        ))
    })
    .await;
    let blob = forge::blob_at(fx.tr.path(), fx.head(), ".sigillr/format");
    let hex = blob.to_hex().to_string();
    *target.lock().expect("lock") =
        Some(format!("/registry.git/objects/{}/{}", &hex[..2], &hex[2..]));
    let err = sigillr::sync::sync(&fx.opts()).await.expect_err("refused");
    assert_eq!(err.exit_code(), 3, "{err}");
    assert!(
        err.to_string().contains("does not match its content"),
        "{err}"
    );
    assert!(err.to_string().contains(&hex), "{err}");
    assert_eq!(
        LocalCopy::open_or_init(&fx.clone_dir())
            .expect("copy")
            .head()
            .expect("head"),
        None
    );
    assert!(!fx.clone_dir().join(INCOMING_DIR).exists());
}

/// DEF-007: an object whose file does not inflate is a refusal (exit 3, nothing kept), exactly
/// as a hash mismatch is, never a transfer failure.
#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_object_with_invalid_zlib() {
    let target: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let t2 = target.clone();
    let fx = Fixture::with_app(2, move |reader| {
        sigillr_api::registry_git::router(reader).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let t = t2.lock().expect("lock").clone();
                async move {
                    if t.as_deref() == Some(req.uri().path()) {
                        use axum::response::IntoResponse;
                        return b"this is not zlib at all".to_vec().into_response();
                    }
                    next.run(req).await
                }
            },
        ))
    })
    .await;
    let blob = forge::blob_at(fx.tr.path(), fx.head(), ".sigillr/format");
    let hex = blob.to_hex().to_string();
    *target.lock().expect("lock") =
        Some(format!("/registry.git/objects/{}/{}", &hex[..2], &hex[2..]));
    let err = sigillr::sync::sync(&fx.opts()).await.expect_err("refused");
    assert_eq!(err.exit_code(), 3, "{err}");
    assert_eq!(
        LocalCopy::open_or_init(&fx.clone_dir())
            .expect("copy")
            .head()
            .expect("head"),
        None
    );
    assert!(state::read(&fx.clone_dir()).expect("state").is_none());
    assert!(!fx.clone_dir().join(INCOMING_DIR).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_reads_packed_upstream() {
    let fx = Fixture::new(4).await;
    let st = run_tool(
        std::process::Command::new("git")
            .args(["-C"])
            .arg(fx.tr.path())
            .args(["repack", "-a", "-d", "-q"]),
        TOOL_TIMEOUT,
    )
    .map(|o| o.status)
    .expect("git repack runs");
    assert!(st.success());
    let loose: Vec<String> = forge::files_under(&fx.tr.path().join("objects"))
        .into_iter()
        .filter(|f| !f.starts_with("pack") && !f.starts_with("info"))
        .collect();
    assert!(loose.is_empty(), "everything is packed: {loose:?}");
    // the object limit holds for objects that come out of a pack, too
    let mut few = fx.opts();
    few.max_objects = 8;
    let err = sigillr::sync::sync(&few)
        .await
        .expect_err("over the object limit");
    assert_eq!(err.exit_code(), 5, "{err}");
    assert!(
        err.to_string().contains("SIGILLR_SYNC_MAX_OBJECTS"),
        "{err}"
    );
    let report = sigillr::sync::sync(&fx.opts()).await.expect("sync");
    assert_eq!(report.head, fx.head());
    assert_eq!(report.new_commits, 5);
    assert!(
        report.objects > 8,
        "every object counts: {}",
        report.objects
    );
    // DEF-044: the copy keeps the pack it received, and nothing loose
    let files = forge::files_under(&fx.clone_dir().join("objects"));
    assert!(files.iter().any(|f| f.starts_with("pack/")), "{files:?}");
    assert!(
        files
            .iter()
            .all(|f| f.starts_with("pack") || f.starts_with("info")),
        "{files:?}"
    );
    LocalCopy::open_or_init(&fx.clone_dir())
        .expect("copy")
        .check(&fx.trusted, ORIGIN, fx.head())
        .expect("the copy checks");
}

/// FTR-025 R-3: a registry packed with deltas by the service syncs into an empty copy over the
/// published files; after 20 more registrations and a merge, a second sync follows it.
#[tokio::test(flavor = "multi_thread")]
async fn sync_copies_delta_packed_registry() {
    let mut fx = Fixture::new(30).await;
    let mut cfg = fx.tr.config().clone();
    cfg.pack = sigillr_store::PackPolicy {
        grace: Duration::ZERO,
        merge_min_age: Duration::ZERO,
        ..sigillr_store::PackPolicy::default()
    };
    fx.tr.close();
    let reg = sigillr_store::Registry::open(&cfg).expect("open");
    let r = reg.housekeep().expect("pass");
    assert!(r.deltas > 0 && r.loose == 0, "{r:?}");
    let head = reg.reader().head().expect("head");
    let report = sigillr::sync::sync(&fx.opts()).await.expect("first sync");
    assert_eq!(report.head, head);
    let now = OffsetDateTime::now_utc();
    for i in 31..=50 {
        reg.register(register_request(i, now), now)
            .expect("register");
    }
    let r = reg.housekeep().expect("merging pass");
    assert!(r.merged >= 2 && r.deltas > 0, "{r:?}");
    let head = reg.reader().head().expect("head");
    let report = sigillr::sync::sync(&fx.opts()).await.expect("second sync");
    assert_eq!(report.head, head);
    LocalCopy::open_or_init(&fx.clone_dir())
        .expect("copy")
        .check(&fx.trusted, ORIGIN, head)
        .expect("the copy checks");
}

/// The copy's loose objects and pack files.
fn copy_files(copy: &Path) -> (usize, usize) {
    let objects = copy.join("objects");
    let mut loose = 0;
    for e in std::fs::read_dir(&objects).expect("objects").flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            loose += std::fs::read_dir(e.path()).expect("fan-out").count();
        }
    }
    let packs = std::fs::read_dir(objects.join("pack"))
        .map(|d| {
            d.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".pack"))
                .count()
        })
        .unwrap_or(0);
    (loose, packs)
}

/// DEF-044 R-2: a copy synced from a packed registry keeps the packs it receives, on the first
/// clone and on an incremental sync, with no object exploded into a loose file; the copy then
/// checks, and a corrupted pack fails its full check.
#[tokio::test(flavor = "multi_thread")]
async fn copy_keeps_received_packs_and_a_corrupt_pack_fails_the_check() {
    let mut fx = Fixture::new(20).await;
    let mut cfg = fx.tr.config().clone();
    cfg.pack = sigillr_store::PackPolicy {
        grace: Duration::ZERO,
        merge_min_age: Duration::ZERO,
        ..sigillr_store::PackPolicy::default()
    };
    fx.tr.close();
    let reg = sigillr_store::Registry::open(&cfg).expect("open");
    let r = reg.housekeep().expect("pass");
    assert_eq!(r.loose, 0, "{r:?}");
    sigillr::sync::sync(&fx.opts()).await.expect("first sync");
    let (loose, packs) = copy_files(&fx.clone_dir());
    assert_eq!(loose, 0, "the first clone keeps packs, nothing loose");
    assert!(packs >= 1);
    let now = OffsetDateTime::now_utc();
    for i in 21..=30 {
        reg.register(register_request(i, now), now)
            .expect("register");
    }
    reg.housekeep().expect("second pass");
    let head = reg.reader().head().expect("head");
    let report = sigillr::sync::sync(&fx.opts()).await.expect("incremental");
    assert_eq!(report.head, head);
    let (loose, packs2) = copy_files(&fx.clone_dir());
    assert_eq!(loose, 0, "the incremental sync keeps packs too");
    assert!(packs2 > packs, "{packs} then {packs2} packs");
    assert!(
        !fx.clone_dir()
            .join(sigillr_store::clone::PROMOTING_FILE)
            .exists()
    );
    LocalCopy::open_or_init(&fx.clone_dir())
        .expect("copy")
        .check(&fx.trusted, ORIGIN, head)
        .expect("the copy checks");
    // one byte of each pack's object data flipped
    let dir = fx.clone_dir().join("objects").join("pack");
    for e in std::fs::read_dir(&dir).expect("packs").flatten() {
        if e.file_name().to_string_lossy().ends_with(".pack") {
            let p = e.path();
            let mut perms = std::fs::metadata(&p).expect("meta").permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            std::fs::set_permissions(&p, perms).expect("writable");
            let mut bytes = std::fs::read(&p).expect("read");
            let mid = bytes.len() / 2;
            bytes[mid] ^= 0xff;
            std::fs::write(&p, bytes).expect("write");
        }
    }
    let mut full = fx.opts();
    full.full_check = true;
    let err = sigillr::sync::sync(&full).await.expect_err("corrupt pack");
    assert_eq!(err.exit_code(), 6, "{err}");
}

/// DEF-044: packs a crash left half moved (the promotion's marker still present) are removed
/// before the next sync reads the copy, and that sync completes the copy again.
#[tokio::test(flavor = "multi_thread")]
async fn interrupted_pack_move_is_undone_by_the_next_sync() {
    let mut fx = Fixture::new(5).await;
    let mut cfg = fx.tr.config().clone();
    cfg.pack = sigillr_store::PackPolicy {
        grace: Duration::ZERO,
        merge_min_age: Duration::ZERO,
        ..sigillr_store::PackPolicy::default()
    };
    fx.tr.close();
    let reg = sigillr_store::Registry::open(&cfg).expect("open");
    sigillr::sync::sync(&fx.opts()).await.expect("first sync");
    let now = OffsetDateTime::now_utc();
    for i in 6..=10 {
        reg.register(register_request(i, now), now)
            .expect("register");
    }
    reg.housekeep().expect("pass");
    // a pack the crashed promotion had moved in, named in the marker
    let stray = "0123456789abcdef0123456789abcdef01234567";
    let dir = fx.clone_dir().join("objects").join("pack");
    std::fs::create_dir_all(&dir).expect("pack dir");
    std::fs::write(dir.join(format!("pack-{stray}.pack")), b"PACK half").expect("pack");
    std::fs::write(dir.join(format!("pack-{stray}.idx")), b"idx half").expect("idx");
    std::fs::write(
        fx.clone_dir().join(sigillr_store::clone::PROMOTING_FILE),
        format!("{stray}\n"),
    )
    .expect("marker");
    let head = reg.reader().head().expect("head");
    let report = sigillr::sync::sync(&fx.opts())
        .await
        .expect("sync after the crash");
    assert_eq!(report.head, head);
    assert!(!dir.join(format!("pack-{stray}.pack")).exists());
    assert!(!dir.join(format!("pack-{stray}.idx")).exists());
    assert!(
        !fx.clone_dir()
            .join(sigillr_store::clone::PROMOTING_FILE)
            .exists()
    );
    LocalCopy::open_or_init(&fx.clone_dir())
        .expect("copy")
        .check(&fx.trusted, ORIGIN, head)
        .expect("the copy checks");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_second_run_exits_4_while_locked() {
    let fx = Fixture::new(1).await;
    std::fs::create_dir_all(fx.clone_dir()).expect("dir");
    let held = state::SyncLock::take(&fx.clone_dir()).expect("lock");
    let err = sigillr::sync::sync(&fx.opts()).await.expect_err("busy");
    assert_eq!(err, SyncError::Busy);
    assert_eq!(err.exit_code(), 4);
    assert_eq!(fx.served.requests(), 0);
    drop(held);
    sigillr::sync::sync(&fx.opts()).await.expect("free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_up_to_date_changes_only_synced_at() {
    let fx = Fixture::new(2).await;
    sigillr::sync::sync(&fx.opts()).await.expect("first");
    let before = snapshot(&fx.clone_dir());
    let st1 = state::read(&fx.clone_dir())
        .expect("state")
        .expect("present");
    std::thread::sleep(Duration::from_millis(1100));
    let r = sigillr::sync::sync(&fx.opts()).await.expect("second");
    assert!(r.up_to_date);
    assert_eq!((r.new_commits, r.objects), (0, 0));
    let after = snapshot(&fx.clone_dir());
    assert_eq!(after.main, before.main);
    assert_eq!(after.objects, before.objects);
    let st2 = state::read(&fx.clone_dir())
        .expect("state")
        .expect("present");
    assert_ne!(st2.synced_at, st1.synced_at);
    assert_eq!(
        state::MirrorState {
            synced_at: st1.synced_at.clone(),
            ..st2
        },
        st1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_unreachable_exits_2() {
    let fx = Fixture::new(0).await;
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    drop(l);
    let mut opts = fx.opts();
    opts.upstream = Url::parse(&format!("http://{addr}/registry.git")).expect("url");
    let err = sigillr::sync::sync(&opts).await.expect_err("no answer");
    assert_eq!(err.exit_code(), 2, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_over_byte_limit_exits_5() {
    let fx = Fixture::new(3).await;
    let mut opts = fx.opts();
    opts.max_bytes = 1024;
    let err = sigillr::sync::sync(&opts)
        .await
        .expect_err("over the limit");
    assert_eq!(err.exit_code(), 5, "{err}");
    assert!(err.to_string().contains("SIGILLR_SYNC_MAX_BYTES"), "{err}");
    assert_eq!(
        LocalCopy::open_or_init(&fx.clone_dir())
            .expect("copy")
            .head()
            .expect("head"),
        None
    );
    assert!(!fx.clone_dir().join(INCOMING_DIR).exists());
    // the object limit, likewise
    let mut opts = fx.opts();
    opts.max_objects = 3;
    let err = sigillr::sync::sync(&opts)
        .await
        .expect_err("over the limit");
    assert_eq!(err.exit_code(), 5, "{err}");
    assert!(
        err.to_string().contains("SIGILLR_SYNC_MAX_OBJECTS"),
        "{err}"
    );
}

/// A TLS loopback server with the committed test PKI's `server_public` certificate (names
/// `sigillr.test`, `localhost`, 127.0.0.1), serving `app`.
async fn tls_upstream(app: axum::Router) -> u16 {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/all/fixtures/pki");
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(fixtures.join("server_public.chain.pem"))
            .expect("chain")
            .collect::<Result<_, _>>()
            .expect("chain");
    let key =
        PrivateKeyDer::from_pem_file(fixtures.join("server_public.test-key.pem")).expect("key");
    let mut tls = rustls::ServerConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("cert");
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                .await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_verifies_tls_name_through_connect_to() {
    let fx = Fixture::new(2).await;
    let port = tls_upstream(sigillr_api::registry_git::router(
        fx.tr.registry().reader().clone(),
    ))
    .await;
    let ca = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/all/fixtures/pki/root.cert.pem");
    let mut opts = fx.opts();
    // the URL names the public origin's own port (here 1); connect_to's port is the one used
    opts.upstream = Url::parse("https://sigillr.test:1/registry.git").expect("url");
    opts.connect_to = Some(("127.0.0.1".to_owned(), port));
    opts.ca_file = Some(ca.clone());
    let r = sigillr::sync::sync(&opts)
        .await
        .expect("the public name verifies");
    assert_eq!(r.head, fx.head());
    // a name the certificate does not carry fails, though the connection goes to the same place
    let mut wrong = fx.opts();
    wrong.clone = fx.work.path().join("other.git");
    wrong.upstream =
        Url::parse(&format!("https://wrong.example:{port}/registry.git")).expect("url");
    wrong.connect_to = Some(("127.0.0.1".to_owned(), port));
    wrong.ca_file = Some(ca);
    let err = sigillr::sync::sync(&wrong).await.expect_err("bad name");
    assert!(matches!(err, SyncError::NoAnswer(_)), "{err}");
    // and without the test CA, the system roots do not know it
    let mut no_ca = opts.clone();
    no_ca.clone = fx.work.path().join("third.git");
    no_ca.ca_file = None;
    assert!(sigillr::sync::sync(&no_ca).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_copy_failing_check_exits_6() {
    let mut fx = Fixture::new(2).await;
    sigillr::sync::sync(&fx.opts()).await.expect("first");
    fx.add(1);
    // the pins lose the signer of the copy's commits
    let before = snapshot(&fx.clone_dir());
    let seen = fx.served.requests();
    let mut opts = fx.opts();
    opts.trusted = AllowedSigners::service(foreign_signer(fx.work.path()).public_key());
    let err = sigillr::sync::sync(&opts).await.expect_err("copy invalid");
    assert_eq!(err.exit_code(), 6, "{err}");
    assert_eq!(snapshot(&fx.clone_dir()), before);
    assert_eq!(
        fx.served.requests(),
        seen,
        "no request reaches the upstream"
    );
    // a commit object in the copy is overwritten (its message altered under its signature)
    let head = LocalCopy::open_or_init(&fx.clone_dir())
        .expect("copy")
        .head()
        .expect("head")
        .expect("a head");
    let repo = forge::open(fx.tr.path());
    let raw = repo
        .find_object(head.object_id())
        .expect("commit")
        .data
        .clone();
    let text = String::from_utf8(raw).expect("text");
    let altered = text.replacen("bind user", "bInd user", 1);
    assert_ne!(altered, text);
    let file = forge::loose_path(&fx.clone_dir(), &head.object_id());
    let mut perms = std::fs::metadata(&file).expect("meta").permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&file, perms).expect("writable");
    let scratch = tempfile::tempdir().expect("tempdir");
    let s = gix::init_bare(scratch.path()).expect("init");
    let id = gix::objs::Write::write_buf(&s.objects, gix::object::Kind::Commit, altered.as_bytes())
        .expect("write");
    std::fs::write(
        &file,
        std::fs::read(forge::loose_path(scratch.path(), &id)).expect("read"),
    )
    .expect("overwrite");
    let before = snapshot(&fx.clone_dir());
    let seen = fx.served.requests();
    // DEF-044: an altered old object is found by the full check (here asked for)
    let mut full = fx.opts();
    full.full_check = true;
    let err = sigillr::sync::sync(&full).await.expect_err("copy invalid");
    assert_eq!(err.exit_code(), 6, "{err}");
    assert_eq!(snapshot(&fx.clone_dir()), before);
    assert_eq!(
        fx.served.requests(),
        seen,
        "no request reaches the upstream"
    );
}

/// DEF-044 R-2: between full checks an incremental sync verifies only what it fetches, so a
/// tampered old object of the copy is not read; the scheduled full check (when due) and
/// `--full-check` find it before any request reaches the upstream.
#[tokio::test(flavor = "multi_thread")]
async fn incremental_sync_checks_new_objects_and_full_check_finds_old_tamper() {
    let mut fx = Fixture::new(3).await;
    let first = sigillr::sync::sync(&fx.opts()).await.expect("first");
    // a blob of the first clone (identity 1's record), substituted in the copy by another blob
    // of the copy
    use sigillr_testkit::tamper;
    let path = sigillr_store::layout::identity_file(&sigillr_testkit::fixtures::user_id(1));
    let target = tamper::blob_at(&fx.clone_dir(), first.head, &path);
    let spare = tamper::blob_at(&fx.clone_dir(), first.head, ".sigillr/format");
    tamper::substitute(&fx.clone_dir(), &target, &spare);
    let st = state::read(&fx.clone_dir())
        .expect("state")
        .expect("present");
    assert!(
        st.full_check.is_some(),
        "a first clone counts as a full check"
    );
    // within the interval: the incremental sync does not read the old object
    fx.add(1);
    let inc = sigillr::sync::sync(&fx.opts()).await.expect("incremental");
    assert_eq!(inc.new_commits, 1);
    // asked for: the full check refuses the copy, before any request
    fx.add(1);
    let seen = fx.served.requests();
    let mut full = fx.opts();
    full.full_check = true;
    let err = sigillr::sync::sync(&full).await.expect_err("tampered");
    assert_eq!(err.exit_code(), 6, "{err}");
    assert_eq!(
        fx.served.requests(),
        seen,
        "no request reaches the upstream"
    );
    // due (an interval of zero: every sync): refused the same way
    let mut due = fx.opts();
    due.full_check_every = Duration::ZERO;
    let err = sigillr::sync::sync(&due).await.expect_err("tampered");
    assert_eq!(err.exit_code(), 6, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_copy_without_state_exits_6() {
    let fx = Fixture::new(1).await;
    sigillr::sync::sync(&fx.opts()).await.expect("first");
    std::fs::remove_file(fx.clone_dir().join(STATE_FILE)).expect("remove");
    let err = sigillr::sync::sync(&fx.opts())
        .await
        .expect_err("copy invalid");
    assert_eq!(err.exit_code(), 6, "{err}");
    assert!(err.to_string().contains(STATE_FILE), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_full_clone_into_emptied_copy() {
    let mut fx = Fixture::new(2).await;
    sigillr::sync::sync(&fx.opts()).await.expect("first");
    for e in std::fs::read_dir(fx.clone_dir()).expect("dir").flatten() {
        let p = e.path();
        if p.is_dir() {
            std::fs::remove_dir_all(&p).expect("rm");
        } else {
            std::fs::remove_file(&p).expect("rm");
        }
    }
    fx.add(1);
    let r = sigillr::sync::sync(&fx.opts()).await.expect("full clone");
    assert!(r.full_clone);
    assert_eq!(r.new_commits, 4);
    assert_eq!(r.head, fx.head());
    assert_eq!(
        state::read(&fx.clone_dir())
            .expect("state")
            .expect("present")
            .verified_commits,
        4
    );
}

/// As built (coordinator, 2026-11-28): a record in the copy altered on the volume (here an
/// identity's record swapped for other bytes) fails the copy's full check before anything is used.
#[tokio::test(flavor = "multi_thread")]
async fn sync_refuses_copy_with_altered_record_exits_6() {
    let fx = Fixture::new(2).await;
    sigillr::sync::sync(&fx.opts()).await.expect("first");
    let uid = sigillr_testkit::fixtures::user_id(1);
    let path = sigillr_store::layout::identity_file(&uid);
    let blob = forge::blob_at(&fx.clone_dir(), fx.head(), &path);
    let file = forge::loose_path(&fx.clone_dir(), &blob);
    let mut perms = std::fs::metadata(&file).expect("meta").permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&file, perms).expect("writable");
    std::fs::write(
        &file,
        forge::loose_blob(b"user_id: user000001\nstatus: active\n"),
    )
    .expect("swap");
    let before = snapshot(&fx.clone_dir());
    let seen = fx.served.requests();
    // DEF-044: found by the full check (asked for here; also when due)
    let mut full = fx.opts();
    full.full_check = true;
    let err = sigillr::sync::sync(&full).await.expect_err("copy invalid");
    assert_eq!(err.exit_code(), 6, "{err}");
    assert!(
        err.to_string().contains(&blob.to_hex().to_string()),
        "{err}"
    );
    assert_eq!(snapshot(&fx.clone_dir()), before);
    assert_eq!(
        fx.served.requests(),
        seen,
        "no request reaches the upstream"
    );
}

/// The notice file and its `.sig` (by `sig_by`) restoring `to` from `from`, as seq 1.
fn notice_files(from: CommitId, to: CommitId, sig_by: &Signer) -> Vec<(String, Vec<u8>)> {
    let notice = sigillr_model::RestoreNotice {
        seq: 1,
        at: OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .expect("time"),
        origin: ORIGIN.to_owned(),
        from,
        to,
    };
    let bytes = sigillr_model::to_yaml(&notice);
    let sig = sig_by.op(&bytes).expect("sign");
    vec![
        (sigillr_store::layout::restore_file(1), bytes),
        (sigillr_store::layout::restore_sig_file(1), sig),
    ]
}

/// A copy of the volume at `backup`, at `dir/<name>`, whose head is moved to `head`.
fn volume_at(backup: &Path, dir: &Path, name: &str) -> PathBuf {
    let to = dir.join(name);
    sigillr_testkit::tamper::copy_registry(backup, &to);
    to
}

/// Serves the volume at `path` on loopback, as the instance would.
async fn serve(path: &Path, trusted: &AllowedSigners) -> Served {
    let reader = sigillr_store::Reader::open(path, trusted).expect("reader");
    Served::start(sigillr_api::registry_git::router(reader)).await
}

/// `fx.opts()` against `served`, into the copy at `clone`.
fn opts_for(fx: &Fixture, served: &Served, clone: &Path) -> SyncOptions {
    let mut o = fx.opts();
    o.upstream = Url::parse(&served.url()).expect("url");
    o.clone = clone.to_path_buf();
    o
}

/// DEF-008 R-4: a copy accepts an upstream head that does not descend from its own only after
/// a valid, signed restore notice that names its head or an ancestor of it; otherwise it
/// refuses, and a copy behind the discarded head is refused too.
#[tokio::test(flavor = "multi_thread")]
async fn copy_accepts_head_after_signed_restore_notice() {
    let mut fx = Fixture::new(1).await;
    let c1 = fx.head();
    let work = tempfile::tempdir().expect("tempdir");
    let backup = volume_at(fx.tr.path(), work.path(), "backup.git");
    // copy Y at C2, copy X at C3
    fx.add(1);
    let c2 = fx.head();
    let y = work.path().join("y.git");
    sigillr::sync::sync(&opts_for(&fx, &fx.served, &y))
        .await
        .expect("sync Y");
    fx.add(1);
    let c3 = fx.head();
    let x = fx.clone_dir();
    sigillr::sync::sync(&fx.opts()).await.expect("sync X");
    // copies of X at C3 for the forged upstreams
    let x_copy = |name: &str| {
        let to = work.path().join(name);
        sigillr_testkit::tamper::copy_registry(&x, &to);
        to
    };
    let forged_copies: Vec<PathBuf> = ["x3", "x4", "x5", "x6", "x7"]
        .iter()
        .map(|n| x_copy(n))
        .collect();

    // the instance restored to C1: the notice N on the backup, by the service
    let restored = volume_at(&backup, work.path(), "restored.git");
    let n = {
        let mut cfg = fx.tr.config().clone();
        cfg.path = restored.clone();
        let reg = sigillr_store::Registry::open_at(&cfg, &[]).expect("open the backup");
        reg.write_restore_notice(c3, OffsetDateTime::now_utc())
            .expect("notice")
            .commit
    };
    let up = serve(&restored, &fx.trusted).await;

    // (1) X (at C3, the discarded head) follows the restore
    let r = sigillr::sync::sync(&opts_for(&fx, &up, &x))
        .await
        .expect("X follows the restore");
    assert_eq!(r.head, n);
    let followed = state::FollowedRestore {
        from: c3,
        to: c1,
        notice: n,
        discarded: c3,
    };
    assert_eq!(r.restore, Some(followed.clone()));
    let st = state::read(&x).expect("state").expect("present");
    assert_eq!(st.head, n);
    assert_eq!(st.restores, vec![followed]);
    let again = sigillr::sync::sync(&opts_for(&fx, &up, &x))
        .await
        .expect("again");
    assert!(again.up_to_date && again.restore.is_none());

    // (2) Y (at C2, behind the discarded head) refuses, and is unchanged
    let before = snapshot(&y);
    match sigillr::sync::sync(&opts_for(&fx, &up, &y)).await {
        Err(SyncError::Refused(m)) => assert!(
            m.contains(&format!("restores from {c3}, which the copy does not hold")),
            "{m}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(snapshot(&y), before);

    // forged upstreams, each against a copy at C3
    let service = fx.service_signer();
    let foreign = foreign_signer(work.path());
    let forged = |name: &str, files: Vec<(String, Vec<u8>)>, signer: Option<&Signer>| {
        let v = volume_at(&backup, work.path(), name);
        let c = forge::commit_with_files(
            &v,
            c1,
            &files,
            signer,
            "restore registry\n\nSigillr-Op: restore\n",
        );
        forge::set_main(&v, c);
        v
    };
    let refused_with = |r: Result<sigillr::sync::SyncReport, SyncError>, needle: &str| match r {
        Err(SyncError::Refused(m)) => assert!(m.contains(needle), "{needle}: {m}"),
        other => panic!("expected a refusal naming `{needle}`, got {other:?}"),
    };

    // (3) the notice's own signature is by an untrusted key
    let v = forged("f3", notice_files(c3, c1, &foreign), Some(&service));
    let s = serve(&v, &fx.trusted).await;
    let res = sigillr::sync::sync(&opts_for(&fx, &s, &forged_copies[0])).await;
    refused_with(res, "is not a valid restore notice");

    // (4) a valid notice, but the commit itself is not signed
    let v = forged("f4", notice_files(c3, c1, &service), None);
    let s = serve(&v, &fx.trusted).await;
    let res = sigillr::sync::sync(&opts_for(&fx, &s, &forged_copies[1])).await;
    refused_with(res, "is not signed");

    // (5) a valid notice that also changes another file
    let mut files = notice_files(c3, c1, &service);
    files.push((
        sigillr_store::layout::README.to_owned(),
        b"changed\n".to_vec(),
    ));
    let v = forged("f5", files, Some(&service));
    let s = serve(&v, &fx.trusted).await;
    let res = sigillr::sync::sync(&opts_for(&fx, &s, &forged_copies[2])).await;
    refused_with(res, "changes more than its notice");

    // (6) a plain rollback to C1, no notice
    let v = volume_at(&backup, work.path(), "f6");
    let s = serve(&v, &fx.trusted).await;
    let res = sigillr::sync::sync(&opts_for(&fx, &s, &forged_copies[3])).await;
    refused_with(res, &format!("there is no restore notice after {c1}"));

    // (7) a valid notice restoring from C2, an ancestor of the copy's C3: accepted
    let v = forged("f7", notice_files(c2, c1, &service), Some(&service));
    let s = serve(&v, &fx.trusted).await;
    let r = sigillr::sync::sync(&opts_for(&fx, &s, &forged_copies[4]))
        .await
        .expect("a notice from an ancestor is followed");
    assert_eq!(
        r.restore.map(|f| (f.from, f.to, f.discarded)),
        Some((c2, c1, c3))
    );
}

/// DEF-026 (R-3): the upstream packs and prunes between the walk's read of
/// `objects/info/packs` and its requests for the remaining objects; the walk reads the list
/// once more and finds them in the new pack.
#[tokio::test(flavor = "multi_thread")]
async fn sync_reads_registry_packed_during_walk() {
    let mut tr = TempRegistry::new();
    tr.close();
    let mut cfg = tr.config().clone();
    cfg.pack.grace = Duration::ZERO;
    let reg = Arc::new(sigillr_store::Registry::open(&cfg).expect("open"));
    let now = OffsetDateTime::now_utc();
    for i in 1..=4 {
        reg.register(register_request(i, now), now)
            .expect("register");
    }
    // the older identities are packed; the newer ones stay loose
    reg.housekeep().expect("first pass");
    for i in 5..=14 {
        reg.register(register_request(i, now), now)
            .expect("register");
    }
    let head = reg.head();

    let trusted = reg.reader().trusted().clone();
    let bare = sigillr_store::Reader::open(tr.path(), &trusted).expect("reader");
    let packer = Arc::clone(&reg);
    let listed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app = sigillr_api::registry_git::router(bare).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let packer = Arc::clone(&packer);
            let listed = Arc::clone(&listed);
            async move {
                let is_list = req.uri().path().ends_with("objects/info/packs");
                let res = next.run(req).await;
                if is_list && !listed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    // the list is answered as it was; then everything loose is packed and,
                    // with no grace, its loose copies removed
                    tokio::task::block_in_place(|| {
                        let r = packer.housekeep().expect("pass during the walk");
                        assert!(r.pruned > 0, "{r:?}");
                    });
                }
                res
            }
        },
    ));
    let served = Served::start(app).await;
    let work = tempfile::tempdir().expect("tempdir");
    let opts = SyncOptions {
        upstream: Url::parse(&served.url()).expect("url"),
        clone: work.path().join("copy.git"),
        trusted: trusted.clone(),
        instance: ORIGIN.to_owned(),
        connect_to: None,
        ca_file: None,
        timeout: Duration::from_secs(60),
        connect_timeout: Duration::from_secs(5),
        max_bytes: 512 << 20,
        max_objects: 5_000_000,
        parallel: 8,
        full_check: false,
        full_check_every: Duration::from_secs(24 * 3600),
    };
    let report = sigillr::sync::sync(&opts).await.expect("sync");
    assert_eq!(report.head, head);
    LocalCopy::open_or_init(&opts.clone)
        .expect("copy")
        .check(&trusted, ORIGIN, head)
        .expect("the copy checks");
}
