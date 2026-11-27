//! `sigillr registry verify` (FEAT-011 R-3).

use std::path::Path;
use std::process::{Command, Output};

use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_n;
use time::macros::datetime;

fn sigillr(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigillr"))
        .args(args)
        .env_remove("SIGILLR_REGISTRY_PATH")
        .output()
        .expect("sigillr binary runs")
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(dir)
        .args(["-c", "user.name=x", "-c", "user.email=x@example.org"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()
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
