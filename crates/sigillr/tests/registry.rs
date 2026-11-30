//! `sigillr registry verify` (FEAT-011 R-3) and `registry init --if-absent` (FEAT-023).

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::path::Path;
use std::process::{Command, Output};

use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_n;
use time::macros::datetime;

fn sigillr(args: &[&str]) -> Output {
    Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(args)
    .env_remove("SIGILLR_REGISTRY_PATH")
    .output()
    .expect("sigillr binary runs")
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = run_tool(
        Command::new("git")
            .arg("--git-dir")
            .arg(dir)
            .args(["-c", "user.name=x", "-c", "user.email=x@example.org"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args),
        TOOL_TIMEOUT,
    )
    .expect("git runs");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn write_outside_service_refused() {
    let tr = TempRegistry::new();
    register_n(tr.registry(), 2, datetime!(2026-01-01 00:00 UTC));
    let path = tr.path().to_str().unwrap().to_owned();

    let ok = sigillr(&["registry", "verify", "--path", &path]);
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let said = String::from_utf8_lossy(&ok.stdout);
    assert!(said.starts_with("verified 3 commits up to "), "{said}");

    // A commit made outside the service: unsigned, on top of head.
    let head = git(tr.path(), &["rev-parse", "refs/heads/main"]);
    let tree = git(tr.path(), &["rev-parse", "refs/heads/main^{tree}"]);
    let foreign = git(
        tr.path(),
        &["commit-tree", &tree, "-p", &head, "-m", "outside"],
    );
    git(tr.path(), &["update-ref", "refs/heads/main", &foreign]);

    let bad = sigillr(&["registry", "verify", "--path", &path]);
    assert_eq!(bad.status.code(), Some(1), "{bad:?}");
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(err.contains(&foreign), "failing commit named: {err}");
}

/// `registry init --if-absent` (FEAT-023 T15): a new registry, the same root again, and a
/// non-empty folder that holds no registry still refused. Without the flag an existing registry
/// is refused as before. Since DEF-008 init also records the root in the private store, so this
/// needs PostgreSQL: `make test-pg`.
#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn registry_init_if_absent_is_idempotent() {
    let db = sigillr_testkit::pg::TestDb::new();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("signing-key");
    sigillr_testkit::write_ed25519_key(&key);
    let key = key.to_str().unwrap().to_owned();
    let repo = dir.path().join("registry");
    let repo = repo.to_str().unwrap().to_owned();
    let init = |path: &str, extra: &[&str]| {
        let mut args = vec![
            "registry",
            "init",
            "--path",
            path,
            "--signing-key",
            &key,
            "--origin",
            "https://sigillr.example.org",
        ];
        args.extend_from_slice(extra);
        Command::new(sigillr_testkit::bin_exe(
            "sigillr",
            env!("CARGO_BIN_EXE_sigillr"),
        ))
        .args(&args)
        .env_remove("SIGILLR_REGISTRY_PATH")
        .env_remove("SIGILLR_PRIVATE_DATABASE_URL_FILE")
        .env("SIGILLR_PRIVATE_DATABASE_URL", db.url())
        .output()
        .expect("sigillr binary runs")
    };

    let first = init(&repo, &["--if-absent"]);
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    let root = String::from_utf8_lossy(&first.stdout).trim().to_owned();
    assert_eq!(root.len(), 40, "root commit printed: {root}");

    let again = init(&repo, &["--if-absent"]);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert_eq!(String::from_utf8_lossy(&again.stdout).trim(), root);

    let plain = init(&repo, &[]);
    assert_eq!(plain.status.code(), Some(1), "{plain:?}");

    let junk = dir.path().join("junk");
    std::fs::create_dir(&junk).unwrap();
    std::fs::write(junk.join("lost+found"), b"x").unwrap();
    let refused = init(junk.to_str().unwrap(), &["--if-absent"]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("holds no registry"),
        "{refused:?}"
    );
}

/// Runs `sigillr` and fails the test if it has not exited within `secs` (a substituted commit
/// whose parent is itself would otherwise loop the chain walk forever).
fn sigillr_within(args: &[&str], secs: u64) -> Output {
    let mut child = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(args)
    .env_remove("SIGILLR_REGISTRY_PATH")
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .spawn()
    .expect("sigillr binary runs");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while child.try_wait().expect("wait").is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("sigillr {args:?} did not exit within {secs} s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    child.wait_with_output().expect("output")
}

/// DEF-007 R-3: `registry verify` rehashes every object reachable from the head and names the
/// first that does not match: a tree nobody reads at the head, and a substituted root commit
/// (named as an object mismatch, not as a bad signature).
#[test]
fn registry_verify_detects_altered_object() {
    use sigillr_store::layout;
    use sigillr_testkit::tamper;

    let make = || {
        let tr = TempRegistry::new();
        register_n(tr.registry(), 3, datetime!(2026-01-01 00:00 UTC));
        tr
    };
    let tr = make();
    let path = tr.path().to_str().unwrap().to_owned();
    let ok = sigillr_within(&["registry", "verify", "--path", &path], 120);
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let said = String::from_utf8_lossy(&ok.stdout);
    assert!(said.contains("objects rehashed"), "{said}");

    // (1) the `identities` tree of commit 2, replaced with commit 3's
    let commit = |tr: &TempRegistry, rev: &str| {
        let hex = git(tr.path(), &["rev-parse", rev]);
        sigillr_model::CommitId::new(tamper::ObjectId::from_hex(hex.as_bytes()).unwrap())
    };
    let c2 = commit(&tr, "refs/heads/main~2");
    let c3 = commit(&tr, "refs/heads/main~1");
    let old = tamper::blob_at(tr.path(), c2, layout::IDENTITIES);
    let other = tamper::blob_at(tr.path(), c3, layout::IDENTITIES);
    tamper::substitute(tr.path(), &old, &other);
    let bad = sigillr_within(&["registry", "verify", "--path", &path], 120);
    assert_eq!(bad.status.code(), Some(1), "{bad:?}");
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        err.contains(&format!("object {old} does not match its content")),
        "the altered tree named: {err}"
    );

    // (2) a fresh registry: the root commit's file replaced with commit 2's (validly signed)
    let tr = make();
    let path = tr.path().to_str().unwrap().to_owned();
    let root = tr.root();
    let c2 = commit(&tr, "refs/heads/main~2");
    tamper::substitute(tr.path(), &root.object_id(), &c2.object_id());
    let bad = sigillr_within(&["registry", "verify", "--path", &path], 120);
    assert_eq!(bad.status.code(), Some(1), "{bad:?}");
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        err.contains(&format!("object {root} does not match its content")),
        "the root commit named as a mismatch: {err}"
    );
    assert!(!err.contains("bad signature"), "{err}");
}
