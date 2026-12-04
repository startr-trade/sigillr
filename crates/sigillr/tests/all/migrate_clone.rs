//! `sigillr migrate` pre-building the index from a verified copy of a running instance's
//! registry (FTR-008 R-3, R-4 and the job's outcome table). The job holds no key of the server
//! and no path to the server's volume: each run has only its configuration.

#[path = "support/forge.rs"]
mod forge;

use std::path::{Path, PathBuf};
use std::process::Output;

use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig};
use sigillr_model::CommitId;
use sigillr_store::clone::LocalCopy;
use sigillr_store::{AllowedSigners, Signer};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;

use forge::Served;

struct Upstream {
    tr: TempRegistry,
    served: Served,
    work: tempfile::TempDir,
    pins: PathBuf,
    next: usize,
}

impl Upstream {
    async fn new(n: usize) -> Upstream {
        let tr = TempRegistry::new();
        let now = OffsetDateTime::now_utc();
        for i in 1..=n {
            tr.registry()
                .register(register_request(i, now), now)
                .expect("register");
        }
        let served = Served::start(sigillr_api::registry_git::router(
            tr.registry().reader().clone(),
        ))
        .await;
        let work = tempfile::tempdir().expect("tempdir");
        let pins = work.path().join("allowed_signers");
        let signer = Signer::load(tr.signing_key_path()).expect("signer");
        std::fs::write(
            &pins,
            AllowedSigners::service(signer.public_key()).to_file(),
        )
        .expect("pins");
        std::fs::create_dir_all(work.path().join("tmp")).expect("tmp");
        Upstream {
            tr,
            served,
            work,
            pins,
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

    /// The claim's stand-in.
    fn claim(&self) -> PathBuf {
        self.work.path().join("claim/registry.git")
    }

    fn tmpdir(&self) -> PathBuf {
        self.work.path().join("tmp")
    }

    /// The job's environment: the two database URLs and the sync rows, nothing else.
    fn env(&self, private: &TestDb, index: &TestDb, clone: bool) -> Vec<(String, String)> {
        let mut v = vec![
            (
                "SIGILLR_PRIVATE_DATABASE_URL".into(),
                private.url().to_owned(),
            ),
            ("SIGILLR_INDEX_DATABASE_URL".into(), index.url().to_owned()),
            ("SIGILLR_SYNC_UPSTREAM".into(), self.served.url()),
            (
                "SIGILLR_SYNC_INSTANCE".into(),
                sigillr_testkit::TEST_ORIGIN.into(),
            ),
            (
                "SIGILLR_SYNC_TRUSTED_SIGNERS".into(),
                self.pins.display().to_string(),
            ),
            ("TMPDIR".into(), self.tmpdir().display().to_string()),
        ];
        if clone {
            v.push((
                "SIGILLR_SYNC_CLONE".into(),
                self.claim().display().to_string(),
            ));
        }
        v
    }
}

async fn migrate(env: Vec<(String, String)>) -> Output {
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(sigillr_testkit::bin_exe(
            "sigillr",
            env!("CARGO_BIN_EXE_sigillr"),
        ))
        .arg("migrate")
        .env_clear()
        .envs(env)
        .output()
        .expect("sigillr runs")
    })
    .await
    .expect("join")
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

async fn next_hash(index: &TestDb) -> Option<String> {
    let ix = Index::connect(IndexConfig::new(
        SecretString::from(index.url().to_owned()),
        index.tls(),
    ))
    .await
    .expect("connect");
    ix.status().await.expect("status").next_hash
}

fn is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|mut d| d.next().is_none())
        .unwrap_or(true)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn migrate_prebuilds_index_from_clone() {
    let mut up = Upstream::new(5).await;
    let (private, index) = (TestDb::new(), TestDb::new());
    let out = migrate(up.env(&private, &index, true)).await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    let head = up.head();
    assert!(
        stdout.contains(&format!(
            "index pre-build from copy at {head} (6 new commits, full clone)"
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("prepared at {head}: 5 identities")),
        "{stdout}"
    );
    assert!(next_hash(&index).await.is_some());
    assert!(is_empty(&up.tmpdir()), "TMPDIR is left empty");

    up.add(3);
    let out = migrate(up.env(&private, &index, true)).await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    let head = up.head();
    assert!(
        stdout.contains(&format!(
            "index pre-build from copy at {head} (3 new commits)"
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("prepared at {head}: 8 identities")),
        "{stdout}"
    );
    assert!(is_empty(&up.tmpdir()), "TMPDIR is left empty");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn migrate_skips_prebuild_without_instance() {
    let up = Upstream::new(1).await;
    let (private, index) = (TestDb::new(), TestDb::new());
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    drop(l);
    let mut env = up.env(&private, &index, true);
    for (k, v) in &mut env {
        if k == "SIGILLR_SYNC_UPSTREAM" {
            *v = format!("http://{addr}/registry.git");
        }
    }
    let out = migrate(env).await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("private store migrated:"), "{stdout}");
    assert!(
        stdout.contains("warning: index pre-build skipped: no instance answered at"),
        "{stdout}"
    );
    assert_eq!(next_hash(&index).await, None, "no next schema is built");
}

#[tokio::test(flavor = "multi_thread")]
async fn migrate_refuses_two_registry_sources() {
    let up = Upstream::new(0).await;
    let out = migrate(vec![
        (
            "SIGILLR_PRIVATE_DATABASE_URL".into(),
            "postgres://u:p@127.0.0.1:1/x".into(),
        ),
        ("SIGILLR_SYNC_UPSTREAM".into(), up.served.url()),
        ("SIGILLR_REGISTRY_PATH".into(), "/nonexistent".into()),
    ])
    .await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(78), "{stdout}{stderr}");
    assert!(
        stderr.contains("set one registry source: SIGILLR_SYNC_UPSTREAM or SIGILLR_REGISTRY_PATH"),
        "{stderr}"
    );
    assert!(!stdout.contains("private store migrated"), "{stdout}");
    assert_eq!(up.served.requests(), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn migrate_skips_prebuild_on_transfer_limit() {
    let up = Upstream::new(3).await;
    let (private, index) = (TestDb::new(), TestDb::new());
    let mut env = up.env(&private, &index, true);
    env.push(("SIGILLR_SYNC_MAX_BYTES".into(), "1KiB".into()));
    let out = migrate(env).await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("warning: index pre-build skipped: transfer from"),
        "{stdout}"
    );
    assert!(stdout.contains("SIGILLR_SYNC_MAX_BYTES"), "{stdout}");
    assert_eq!(
        LocalCopy::open_or_init(&up.claim())
            .expect("copy")
            .head()
            .expect("head"),
        None,
        "the copy is unchanged"
    );
    assert_eq!(next_hash(&index).await, None);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn migrate_fails_on_copy_refused() {
    let up = Upstream::new(2).await;
    let (private, index) = (TestDb::new(), TestDb::new());
    let out = migrate(up.env(&private, &index, true)).await;
    assert_eq!(out.status.code(), Some(0), "{:?}", text(&out));
    // the copy on the claim is altered between runs: a record swapped for other bytes
    let uid = sigillr_testkit::fixtures::user_id(1);
    let blob = forge::blob_at(
        &up.claim(),
        up.head(),
        &sigillr_store::layout::identity_file(&uid),
    );
    let file = forge::loose_path(&up.claim(), &blob);
    let mut perms = std::fs::metadata(&file).expect("meta").permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&file, perms).expect("writable");
    std::fs::write(&file, forge::loose_blob(b"user_id: user000001\n")).expect("swap");
    let before = forge::files_under(&up.claim());
    let fresh = TestDb::new();
    let out = migrate(up.env(&private, &fresh, true)).await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    // DEF-044: within the full-check interval the copy's check does not re-hash old objects;
    // the pre-build's checked reads then refuse the altered record
    assert!(
        stderr.contains("registry copy invalid:")
            || stderr.contains(&format!("object {blob} does not match its content")),
        "{stderr}"
    );
    assert_eq!(
        forge::files_under(&up.claim()),
        before,
        "the copy is left as it was"
    );
    assert_eq!(next_hash(&fresh).await, None, "no next schema is built");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL"]
async fn migrate_scratch_copy_is_removed() {
    let up = Upstream::new(2).await;
    let (private, index) = (TestDb::new(), TestDb::new());
    let out = migrate(up.env(&private, &index, false)).await;
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("full clone"), "{stdout}");
    assert!(is_empty(&up.tmpdir()), "the scratch copy is removed");
}
