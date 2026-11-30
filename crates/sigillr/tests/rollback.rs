//! DEF-008: the server never goes back to an older registry head. The last verified head is
//! recorded in the private store; a head that does not descend from it, or from the index's
//! commit, is refused at start and while running; only `registry restore` moves the record back,
//! and a start with no record is refused until `registry init` or `registry adopt` writes one.
//! Needs PostgreSQL: `make test-pg`. `restore_to_older_head_needs_explicit_command` runs its
//! crash step only with `--features test-hooks`.

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use sigillr::service::StartError;
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{AuditEvent, By, CommitId, MemoryAuditSink, Subject};
use sigillr_private::HeadEvent;
use sigillr_store::notice::restore_notice;
use sigillr_store::{Fault, Reader, StoreError, layout};
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{TEST_ORIGIN, tamper};
use support::client::PUBLIC_HOST;
use support::{Options, Setup, TestCa, TestServer};

/// An HTTP/2 client of the public host with no certificate (gRPC needs HTTP/2).
fn anonymous(server: &TestServer) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let mut tls = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

async fn get(c: &reqwest::Client, server: &TestServer, path: &str) -> (u16, String) {
    let res = c
        .get(format!(
            "https://{PUBLIC_HOST}:{}{path}",
            server.addr.port()
        ))
        .send()
        .await
        .expect("request");
    let status = res.status().as_u16();
    (status, res.text().await.expect("body"))
}

/// The gRPC `GetKey` of `fp`: (`grpc-status`, `sigillr-code`).
async fn grpc_get_key(
    c: &reqwest::Client,
    server: &TestServer,
    fp: &str,
) -> (Option<String>, Option<String>) {
    let mut msg = vec![0x0a, u8::try_from(fp.len()).expect("short")];
    msg.extend_from_slice(fp.as_bytes());
    let mut frame = vec![0u8];
    frame.extend_from_slice(&u32::try_from(msg.len()).expect("len").to_be_bytes());
    frame.extend_from_slice(&msg);
    let res = c
        .post(format!(
            "https://{PUBLIC_HOST}:{}/sigillr.lookup.v1.Lookup/GetKey",
            server.addr.port()
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(frame)
        .send()
        .await
        .expect("gRPC request");
    let header = |n: &str| {
        res.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    (header("grpc-status"), header("sigillr-code"))
}

/// The value of the gauge `name` last exported, whatever its number type.
fn gauge(
    provider: &opentelemetry_sdk::metrics::SdkMeterProvider,
    exporter: &opentelemetry_sdk::metrics::InMemoryMetricExporter,
    name: &str,
) -> Option<f64> {
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    provider.force_flush().expect("flush");
    let last = exporter.get_finished_metrics().expect("metrics").pop()?;
    let m = last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .find(|m| m.name() == name)?;
    match m.data() {
        AggregatedMetrics::U64(MetricData::Gauge(g)) => {
            g.data_points().last().map(|p| p.value() as f64)
        }
        AggregatedMetrics::I64(MetricData::Gauge(g)) => {
            g.data_points().last().map(|p| p.value() as f64)
        }
        AggregatedMetrics::F64(MetricData::Gauge(g)) => g.data_points().last().map(|p| p.value()),
        _ => None,
    }
}

/// Registers fixture identity `i` through the server's registry and applies it to the index.
async fn register(server: &TestServer, i: usize) -> CommitId {
    let now = server.service.clock.now();
    let c = server
        .service
        .registry
        .register(register_request(i, now), now)
        .expect("register")
        .commit;
    server
        .service
        .index
        .apply(server.service.registry.reader(), c)
        .await
        .expect("applied");
    c
}

/// Waits (up to 20 s) until the private store records `head`.
async fn wait_recorded(server: &TestServer, head: CommitId) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let r = server
            .service
            .private
            .registry_head()
            .get()
            .await
            .expect("read the record");
        if r.as_ref().map(|r| r.head) == Some(head) {
            return;
        }
        assert!(Instant::now() < deadline, "the record is {r:?}, not {head}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A copy of `server`'s registry volume (a backup), at `dir/<name>`.
fn backup(server: &TestServer, dir: &Path, name: &str) -> PathBuf {
    let to = dir.join(name);
    tamper::copy_registry(server.repo(), &to);
    to
}

/// Drops the index's live and next schemas on the database at `url`.
async fn drop_index(url: &str) {
    Index::connect(IndexConfig::new(
        secrecy::SecretString::from(url.to_owned()),
        sigillr_pg::DbTls::Off,
    ))
    .await
    .expect("index")
    .discard()
    .await
    .expect("drop the index");
}

/// The start error, for a start that must be refused.
fn refused(r: Result<TestServer, StartError>) -> StartError {
    match r {
        Err(e) => e,
        Ok(s) => panic!("the server started at {}", s.head()),
    }
}

/// Asserts `e` is the start refusal `RolledBack { recorded, head }`, naming both.
fn assert_rolled_back(e: &StartError, recorded: CommitId, head: CommitId) {
    match e {
        StartError::Registry(StoreError::RolledBack {
            recorded: r,
            head: h,
        }) => assert_eq!((*r, *h), (recorded, head), "{e}"),
        other => panic!("expected RolledBack {{ {recorded}, {head} }}, got {other:?}"),
    }
    let text = e.to_string();
    assert!(
        text.contains(&recorded.to_string()) && text.contains(&head.to_string()),
        "{text}"
    );
}

/// `sigillr <args>` with exactly `vars` (and `extra`) as its `SIGILLR_*` settings.
fn sigillr(vars: &BTreeMap<String, String>, args: &[&str], extra: &[(&str, &str)]) -> Output {
    let mut c = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ));
    for (k, _) in std::env::vars() {
        if k.starts_with("SIGILLR_") {
            c.env_remove(k);
        }
    }
    c.envs(vars)
        .envs(extra.iter().copied())
        .args(args)
        .output()
        .expect("sigillr binary runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The audit events of `kind`.
fn events(audit: &MemoryAuditSink, kind: &str) -> Vec<AuditEvent> {
    audit
        .events()
        .into_iter()
        .filter(|e| e.kind == kind)
        .collect()
}

/// A reader of the volume at `path` that trusts the service key of `server`.
fn reader(server: &TestServer, path: &Path) -> Reader {
    Reader::open(path, server.service.registry.reader().trusted()).expect("reader")
}

/// The private store's record, from a test's own connection.
async fn recorded(url: &str) -> Option<sigillr_private::RecordedHead> {
    support::server::private_store(url)
        .await
        .registry_head()
        .get()
        .await
        .expect("read the record")
}

/// R-1: a registry whose head was moved back is refused at start (by the record and by the
/// index's commit), and a head moved back while the server runs is refused when read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn server_refuses_registry_rolled_back_to_older_head() {
    // (1) the harness records the root; register A (C1) and B (C2); "stop" (the volume is
    // copied, so the first server keeps its lock and does nothing more)
    let server = TestServer::start().await;
    let c1 = register(&server, 1).await;
    let c2 = register(&server, 2).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let volume = backup(&server, dir.path(), "registry.git");

    // (2) the ref and the marker moved back to C1: the start is refused, naming both
    tamper::rewind_main(&volume, c1);
    let e = refused(server.start_over(&volume, Options::default(), &[]).await);
    assert_rolled_back(&e, c2, c1);

    // (3) with the index dropped, the record alone refuses it
    wait_recorded(&server, c2).await;
    drop_index(server.db().url()).await;
    let e = refused(server.start_over(&volume, Options::default(), &[]).await);
    assert_rolled_back(&e, c2, c1);

    // (4) put forward again, it starts and the index is rebuilt at C2
    tamper::rewind_main(&volume, c2);
    let again = server
        .start_over(&volume, Options::default(), &[])
        .await
        .expect("starts at C2");
    assert_eq!(again.service.index.state().await.expect("state").commit, c2);

    // (5) moved back while running: the checked read refuses it; the index stays at C2
    tamper::rewind_main(&volume, c1);
    match again.service.registry.reader().head() {
        Err(StoreError::RolledBack { recorded, head }) => assert_eq!((recorded, head), (c2, c1)),
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert_eq!(again.service.index.state().await.expect("state").commit, c2);
}

/// R-2: a revocation is never undone by moving the head back: lookups answer 503
/// `registry_not_verified`, readiness and the gauge say so, writes are refused, one
/// `registry.rollback_refused` is emitted, and a new server refuses to start.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revocation_survives_head_rollback() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    let exporter = InMemoryMetricExporter::default();
    let periodic = PeriodicReader::builder(exporter.clone())
        .with_interval(Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(periodic).build();
    let audit = Arc::new(MemoryAuditSink::new());
    let server = TestServer::start_with(Options {
        metrics: Some(sigillr_telemetry::Metrics::new(&provider.meter("sigillr"))),
        audit: Some(audit.clone()),
        ..Options::default()
    })
    .await;
    let now = server.service.clock.now();
    let registry = Arc::clone(&server.service.registry);
    let req = register_request(1, now);
    let a = req.user_id.clone();
    let k1 = req.key.fingerprint;
    let c1 = registry.register(req, now).expect("register A").commit;
    let c2 = registry
        .revoke_key(&a, &k1, By::User, "user", None, now)
        .expect("revoke k1")
        .commit;
    server
        .service
        .index
        .apply(registry.reader(), c2)
        .await
        .expect("applied");
    let c = anonymous(&server);
    let (status, body) = get(&c, &server, &format!("/v1/keys/{k1}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["status"], "revoked", "{body}");

    // the head moved back to before the revocation, while the server runs
    tamper::rewind_main(server.repo(), c1);

    // (1) REST: 503 registry_not_verified, never 200 active
    let (status, body) = get(&c, &server, &format!("/v1/keys/{k1}")).await;
    assert_eq!(status, 503, "{body}");
    let problem: Value = serde_json::from_str(&body).expect("problem json");
    assert_eq!(problem["code"], "registry_not_verified", "{body}");

    // (2) gRPC: UNAVAILABLE with sigillr-code registry_not_verified
    let (grpc, code) = grpc_get_key(&c, &server, &k1.to_string()).await;
    assert_eq!(grpc.as_deref(), Some("14"), "UNAVAILABLE");
    assert_eq!(code.as_deref(), Some("registry_not_verified"));

    // (3) readiness: 503, and the problem line names both commits
    let (status, body) = get(&c, &server, "/readyz").await;
    assert_eq!(status, 503, "{body}");
    let ready: Value = serde_json::from_str(&body).expect("json");
    assert!(
        ready["problems"]
            .as_array()
            .expect("problems")
            .iter()
            .any(|p| p
                .as_str()
                .is_some_and(|p| p.contains(&c1.to_string()) && p.contains(&c2.to_string()))),
        "{body}"
    );

    // (4) the gauge reads 0, and (7) one rollback_refused is emitted, within the gauge task's
    // interval
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let v = gauge(&provider, &exporter, "sigillr.registry.verified");
        let n = events(&audit, "registry.rollback_refused").len();
        if v == Some(0.0) && n > 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "gauge {v:?}, {n} rollback_refused events"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // (5) the index still holds the revocation at C2
    let dump = server.service.index.dump().await.expect("dump");
    assert_eq!(dump.commit, c2);
    let (_, k) = dump
        .keys
        .iter()
        .find(|(_, k)| k.fingerprint == k1)
        .expect("k1 indexed");
    assert_eq!(k.status, sigillr_model::KeyStatus::Revoked);

    // (6) a write is refused before an edit is built, and the ref is not moved
    let wrote = server
        .service
        .commit_and_index(&a, |_| Ok(()))
        .await
        .expect_err("the write is refused");
    match wrote {
        StoreError::NotVerified {
            fault: Fault::RolledBack { recorded, head },
        } => assert_eq!((recorded, head), (c2, c1)),
        other => panic!("expected NotVerified(RolledBack), got {other:?}"),
    }
    let main = std::fs::read_to_string(server.repo().join("refs/heads/main")).expect("ref");
    assert_eq!(main.trim(), c1.to_string());

    // (7) exactly one event, naming the head and the recorded head
    let ev = events(&audit, "registry.rollback_refused");
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(
        ev[0].subjects,
        vec![
            Subject::Commit(c1),
            Subject::Other("recorded_head", c2.to_string())
        ]
    );

    // (8) a second server on the volume, with a fresh index, refuses to start
    wait_recorded(&server, c2).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let volume = backup(&server, dir.path(), "registry.git");
    let fresh = TestDb::new();
    let e = refused(
        server
            .start_over(
                &volume,
                Options::default(),
                &[("SIGILLR_INDEX_DATABASE_URL", fresh.url().to_owned())],
            )
            .await,
    );
    assert_rolled_back(&e, c2, c1);
}

/// A restore fixture: a server with C1, a backup at C1, then C2 and C3, recorded at C3.
struct Restored {
    server: TestServer,
    dir: tempfile::TempDir,
    backup: PathBuf,
    c1: CommitId,
    c2: CommitId,
    c3: CommitId,
}

async fn restore_fixture(audit: Option<Arc<MemoryAuditSink>>) -> Restored {
    let server = TestServer::start_with(Options {
        audit: audit.map(|a| a as Arc<dyn sigillr_model::AuditSink>),
        ..Options::default()
    })
    .await;
    let c1 = register(&server, 1).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let backup = backup(&server, dir.path(), "backup.git");
    let c2 = register(&server, 2).await;
    let c3 = register(&server, 3).await;
    Restored {
        server,
        dir,
        backup,
        c1,
        c2,
        c3,
    }
}

/// The settings of `server`, over the volume at `path`.
fn vars_on(server: &TestServer, path: &Path) -> BTreeMap<String, String> {
    let mut v = server.vars().clone();
    v.insert(
        "SIGILLR_REGISTRY_PATH".into(),
        path.to_str().expect("utf-8").into(),
    );
    v
}

/// R-3: an older backup is accepted only through `registry restore`, which records the restore
/// in the private store and the audit log and writes a signed restore notice.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn restore_to_older_head_needs_explicit_command() {
    let f = restore_fixture(None).await;
    let (c1, c2, c3) = (f.c1, f.c2, f.c3);

    // (1) the backup swapped in: the start is refused, naming C3 and C1
    let e = refused(
        f.server
            .start_over(&f.backup, Options::default(), &[])
            .await,
    );
    assert_rolled_back(&e, c3, c1);

    // (2) refusals: each exits 1 and leaves the record at C3
    wait_recorded(&f.server, c3).await;
    let vars = vars_on(&f.server, &f.backup);
    let url = vars["SIGILLR_PRIVATE_DATABASE_URL"].clone();
    let (s1, s2, s3) = (c1.to_string(), c2.to_string(), c3.to_string());
    for args in [
        vec!["registry", "restore", "--to", &s1, "--from", &s2],
        vec!["registry", "restore", "--to", &s2, "--from", &s3],
        vec!["registry", "restore", "--to", &s1[..12], "--from", &s3],
    ] {
        let out = sigillr(&vars, &args, &[]);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        assert_eq!(recorded(&url).await.expect("a record").head, c3);
    }
    {
        // a writer holds the registry's lock
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(f.backup.join(sigillr_store::LOCK_FILE))
            .expect("lock file");
        lock.lock().expect("take the lock");
        let out = sigillr(
            &vars,
            &["registry", "restore", "--to", &s1, "--from", &s3],
            &[],
        );
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(stderr(&out).contains("stop the service first"), "{out:?}");
        assert_eq!(recorded(&url).await.expect("a record").head, c3);
    }

    // (3) the restore itself
    let out = sigillr(
        &vars,
        &["registry", "restore", "--to", &s1, "--from", &s3],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let r = reader(&f.server, &f.backup);
    let n = r.head().expect("head");
    let said = stdout(&out);
    for c in [c3, c1, n] {
        assert!(said.contains(&c.to_string()), "{said}");
    }
    assert_eq!(r.verify_chain(Some(c1), n).expect("N's parent is C1"), 1);
    let notice = restore_notice(&r, n).expect("checked").expect("a notice");
    assert_eq!(
        (notice.from, notice.to, notice.seq, notice.origin.as_str()),
        (c3, c1, 1, TEST_ORIGIN)
    );
    let heads = support::server::private_store(&url).await;
    let restores = heads.registry_head().restores().await.expect("restores");
    assert_eq!(restores.len(), 1);
    assert_eq!((restores[0].0, restores[0].1, restores[0].2), (c3, c1, n));
    let rec = heads
        .registry_head()
        .get()
        .await
        .expect("get")
        .expect("a record");
    assert_eq!(rec.head, n);
    assert_eq!(rec.pending, Some(HeadEvent::Restored { from: c3, to: c1 }));
    let index = Index::connect(IndexConfig::new(
        secrecy::SecretString::from(vars["SIGILLR_INDEX_DATABASE_URL"].clone()),
        sigillr_pg::DbTls::Off,
    ))
    .await
    .expect("index");
    assert_eq!(index.floor().await.expect("floor"), None);

    // (4) crash recovery: a restore stopped after its notice completes when run again
    if cfg!(feature = "test-hooks") {
        let g = restore_fixture(None).await;
        wait_recorded(&g.server, g.c3).await;
        let gvars = vars_on(&g.server, &g.backup);
        let (g1, g3) = (g.c1.to_string(), g.c3.to_string());
        let args = ["registry", "restore", "--to", &g1, "--from", &g3];
        let out = sigillr(
            &gvars,
            &args,
            &[("SIGILLR_TEST_RESTORE_STOP_AFTER", "notice")],
        );
        assert_ne!(out.status.code(), Some(0), "{out:?}");
        let gurl = gvars["SIGILLR_PRIVATE_DATABASE_URL"].clone();
        assert_eq!(recorded(&gurl).await.expect("a record").head, g.c3);
        let out = sigillr(&gvars, &args, &[]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let gr = reader(&g.server, &g.backup);
        let gn = gr.head().expect("head");
        assert_eq!(gr.verify_chain(Some(g.c1), gn).expect("one notice"), 1);
        let snap = gr.snapshot(gn).expect("snapshot");
        assert!(snap.exists(&layout::restore_file(1)).expect("read"));
        assert!(!snap.exists(&layout::restore_file(2)).expect("read"));
        assert_eq!(recorded(&gurl).await.expect("a record").head, gn);
    } else {
        println!("step (4) skipped: build with --features test-hooks to run the crash step");
    }

    // (5) the start on the restored volume: index at N, one registry.restored event
    let audit = Arc::new(MemoryAuditSink::new());
    let restored = f
        .server
        .start_over(
            &f.backup,
            Options {
                audit: Some(audit.clone()),
                ..Options::default()
            },
            &[],
        )
        .await
        .expect("starts after the restore");
    assert_eq!(
        restored.service.index.state().await.expect("state").commit,
        n
    );
    let ev = events(&audit, "registry.restored");
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(
        ev[0].subjects,
        vec![
            Subject::Commit(n),
            Subject::Other("restored_to", c1.to_string()),
            Subject::Other("discarded_head", c3.to_string()),
        ]
    );
    assert_eq!(recorded(&url).await.expect("a record").pending, None);

    // (6) verify lists the notice and checks the record
    let path = f.backup.to_str().expect("utf-8").to_owned();
    let out = sigillr(&vars, &["registry", "verify", "--path", &path], &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let said = stdout(&out);
    assert!(
        said.contains(&format!("restore notice {n}: from {c3} to {c1}")),
        "{said}"
    );
    assert!(
        said.contains(&format!("head descends from the recorded head {n}")),
        "{said}"
    );

    // (7) restoring "from" the notice is refused
    let sn = n.to_string();
    let out = sigillr(
        &vars,
        &["registry", "restore", "--to", &s1, "--from", &sn],
        &[],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(recorded(&url).await.expect("a record").head, n);
    drop(f.dir);
}

/// R-5: a registry with no recorded head is refused at start, naming `registry init` and
/// `registry adopt`; only init (creating the registry) or adopt records a first head.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn start_without_recorded_head_refuses_until_init_or_adopt() {
    // (1) a registry made by Registry::init alone: no record, and the start is refused
    let setup = Setup::new();
    let root = setup.root();
    // the private store migrated (as the migration Job does), with nothing recorded
    setup.private().await;
    let e = refused(setup.start(Options::default()).await);
    match &e {
        StartError::Registry(StoreError::NotRecorded { head }) => assert_eq!(*head, root),
        other => panic!("expected NotRecorded, got {other:?}"),
    }
    let text = e.to_string();
    assert!(text.contains("sigillr registry init"), "{text}");
    assert!(
        text.contains(&format!("sigillr registry adopt --head {root}")),
        "{text}"
    );
    let url = setup.vars["SIGILLR_PRIVATE_DATABASE_URL"].clone();

    // (2) init --if-absent on that volume refuses, naming adopt and the head; still no record
    let out = sigillr(&setup.vars, &["registry", "init", "--if-absent"], &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = stderr(&out);
    assert!(
        err.contains("registry adopt") && err.contains(&root.to_string()),
        "{err}"
    );
    assert!(recorded(&url).await.is_none());

    // (3) an abbreviated or a wrong head is refused
    let sroot = root.to_string();
    let other = "0".repeat(40);
    for head in [&sroot[..12], other.as_str()] {
        let out = sigillr(&setup.vars, &["registry", "adopt", "--head", head], &[]);
        assert_eq!(out.status.code(), Some(1), "{head}: {out:?}");
        assert!(recorded(&url).await.is_none());
    }

    // (4) adopt records it; the start then succeeds, with one registry.adopted event
    let out = sigillr(&setup.vars, &["registry", "adopt", "--head", &sroot], &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(recorded(&url).await.expect("a record").head, root);
    let audit = Arc::new(MemoryAuditSink::new());
    let adopted = setup
        .start(Options {
            audit: Some(audit.clone()),
            ..Options::default()
        })
        .await
        .expect("starts after adopt");
    let ev = events(&audit, "registry.adopted");
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].subjects, vec![Subject::Commit(root)]);

    // (5) an empty volume while a head is recorded: init refuses, with or without --if-absent
    let empty = setup.dir().join("empty.git");
    let mut vars = setup.vars.clone();
    vars.insert(
        "SIGILLR_REGISTRY_PATH".into(),
        empty.to_str().expect("utf-8").into(),
    );
    for extra in [&[][..], &["--if-absent"][..]] {
        let mut args = vec!["registry", "init"];
        args.extend_from_slice(extra);
        let out = sigillr(&vars, &args, &[]);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        assert!(stderr(&out).contains("never init in its place"), "{out:?}");
    }

    // (6) a new volume and an empty private store: init --if-absent creates and records it
    let fresh = Setup::new();
    let volume = fresh.dir().join("new.git");
    let mut fvars = fresh.vars.clone();
    fvars.insert(
        "SIGILLR_REGISTRY_PATH".into(),
        volume.to_str().expect("utf-8").into(),
    );
    let out = sigillr(&fvars, &["registry", "init", "--if-absent"], &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let new_root: CommitId = stdout(&out).trim().parse().expect("the root is printed");
    let furl = fvars["SIGILLR_PRIVATE_DATABASE_URL"].clone();
    let rec = recorded(&furl).await.expect("a record");
    assert_eq!(rec.head, new_root);
    assert_eq!(rec.pending, Some(HeadEvent::Initialised));
    let out = sigillr(&fvars, &["registry", "init", "--if-absent"], &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(stdout(&out).trim(), new_root.to_string());
    let audit = Arc::new(MemoryAuditSink::new());
    let mut fresh_on_volume = fresh;
    fresh_on_volume.vars = fvars;
    let initialised = fresh_on_volume
        .start(Options {
            audit: Some(audit.clone()),
            ..Options::default()
        })
        .await
        .expect("starts after init");
    let ev = events(&audit, "registry.initialised");
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].subjects, vec![Subject::Commit(new_root)]);

    // (7) adopt with the index ahead of the volume: refused without --from; with it, a notice
    let server = TestServer::start().await;
    let c1 = register(&server, 1).await;
    let c2 = register(&server, 2).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let behind = backup(&server, dir.path(), "behind.git");
    tamper::rewind_main(&behind, c1);
    let empty_private = TestDb::new();
    support::server::private_store(empty_private.url()).await;
    let mut avars = vars_on(&server, &behind);
    avars.insert(
        "SIGILLR_PRIVATE_DATABASE_URL".into(),
        empty_private.url().to_owned(),
    );
    let (s1, s2) = (c1.to_string(), c2.to_string());
    let out = sigillr(&avars, &["registry", "adopt", "--head", &s1], &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains(&format!("--from {c2}")), "{out:?}");
    assert!(recorded(empty_private.url()).await.is_none());
    let out = sigillr(
        &avars,
        &["registry", "adopt", "--head", &s1, "--from", &s2],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let r = reader(&server, &behind);
    let n = r.head().expect("head");
    let notice = restore_notice(&r, n).expect("checked").expect("a notice");
    assert_eq!((notice.from, notice.to), (c2, c1));
    let rec = recorded(empty_private.url()).await.expect("a record");
    assert_eq!(rec.head, n);
    assert_eq!(rec.pending, Some(HeadEvent::Restored { from: c2, to: c1 }));
    drop((adopted, initialised));
}
